import { constants, open, fstat, read, close } from 'node:fs';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { constants as osConstants } from 'node:os';
import { types } from 'node:util';
import { isMainThread } from 'node:worker_threads';
import { canonicalJsonBytes, parseCanonicalJsonBytes } from '@gjc-remote/shared/strict-json';

// Private source component, not package authority. Initial CODE-package policy
// authentication and lifetime protection MUST precede use of this verifier.
// Byte bounds are not operation deadlines. A caller isolating stalled I/O must
// retain late cleanup ownership; racing a promise does not cancel acquisition.
const PURPOSE = 'gjc.service-status.private-native/v1';
const POLICY_PURPOSE = 'gjc.service-status.private-native-policy/v1';
const PACKAGE = '@gjc-remote/native-control';
const VERSION = '2.1.0';
const MAX = 16777216;
const CHUNK = 65536;
const LIMITS = Object.freeze({
  manifest: Object.freeze({ maxBytes: 4096, maxDepth: 8, maxNodes: 256 }),
  policy: Object.freeze({ maxBytes: 16384, maxDepth: 8, maxNodes: 256 }),
  signature: Object.freeze({ maxBytes: 2048, maxDepth: 4, maxNodes: 32 }),
});
const BRIDGE = Object.freeze({ target: 'service_status_bridge', productName: 'service-status-bridge', productExtension: 'node', type: 'loadable_module', napi: 8, exports: Object.freeze(['monotonicNs', 'createBridge', 'createSealedFile']) });
const HOST = Object.freeze({ target: 'service_status_host', productName: 'service-status-host', productExtension: '', type: 'executable' });
const PATHS = Object.freeze({
  policy: new URL('../release-keys/service-status-native-policy.json', import.meta.url),
  manifest: new URL('../build/Release/service-status-native.manifest.json', import.meta.url),
  signature: new URL('../build/Release/service-status-native.manifest.json.sig', import.meta.url),
  bridge: new URL('../build/Release/service-status-bridge.node', import.meta.url),
  host: new URL('../build/Release/service-status-host', import.meta.url),
});
const retainedOwners = new Set();
const ta = Object.getPrototypeOf(Uint8Array.prototype);
const backingGetter = Object.getOwnPropertyDescriptor(ta, 'buffer').get;
const offsetGetter = Object.getOwnPropertyDescriptor(ta, 'byteOffset').get;
const lengthGetter = Object.getOwnPropertyDescriptor(ta, 'byteLength').get;

class PrivateNativeError extends Error {
  constructor(reason, cleanup = []) {
    const code = `PRIVATE_NATIVE_${reason}`;
    super(code);
    this.name = 'PrivateNativeError';
    this.code = code;
    this.operation = 'verify_installed_service_status_native';
    this.writes = 0;
    this.cleanupUncertain = cleanup.length !== 0;
    this.cleanup = Object.freeze(cleanup);
  }
}
function fail(reason = 'INVALID') { throw new PrivateNativeError(reason); }
function sanitized(error) { return error instanceof PrivateNativeError ? error : new PrivateNativeError('INVALID'); }
function record(value, keys) {
  if (value === null || typeof value !== 'object' || types.isProxy(value) || Object.getPrototypeOf(value) !== Object.prototype) fail();
  const names = Reflect.ownKeys(value);
  if (names.length !== keys.length || keys.some((key) => !names.includes(key))) fail();
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const copy = {};
  for (const key of keys) {
    const descriptor = descriptors[key];
    if (!descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) fail();
    Object.defineProperty(copy, key, { value: descriptor.value, enumerable: true });
  }
  return copy;
}
function array(value, minimum, maximum) {
  if (types.isProxy(value) || !Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype) fail();
  const length = Object.getOwnPropertyDescriptor(value, 'length').value;
  if (length < minimum || length > maximum || Reflect.ownKeys(value).length !== length + 1) fail();
  const result = [];
  for (let index = 0; index < length; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) fail();
    result.push(descriptor.value);
  }
  return result;
}
function freeze(value) {
  if (value !== null && typeof value === 'object') {
    for (const item of Object.values(value)) freeze(item);
    Object.freeze(value);
  }
  return value;
}
function architecture(value) { if (value !== 'arm64' && value !== 'x64') fail('TARGET'); return value; }
function size(value) { if (!Number.isSafeInteger(value) || value < 1 || value > MAX) fail('LENGTH'); return value; }
function digest(value) { if (typeof value !== 'string' || value.length !== 64 || /[^0-9a-f]/.test(value)) fail(); return value; }
function keyId(value) { if (typeof value !== 'string' || value.length < 1 || value.length > 128 || !/^[A-Za-z0-9]/.test(value) || /[^A-Za-z0-9._-]/.test(value)) fail(); return value; }
function algorithm(value) { if (value !== 'ed25519' && value !== 'p256') fail('KEY'); return value; }
function identity(value, expected, measured) {
  const item = record(value, [...Object.keys(expected), ...(measured ? ['size', 'sha256'] : [])]);
  const result = {};
  for (const [key, constant] of Object.entries(expected)) {
    if (key === 'exports') {
      const entries = array(item.exports, 3, 3);
      if (entries.some((entry, index) => entry !== constant[index])) fail();
      result.exports = [...entries];
    } else {
      if (item[key] !== constant) fail();
      result[key] = constant;
    }
  }
  if (measured) { result.size = size(item.size); result.sha256 = digest(item.sha256); }
  return result;
}
function scope(value, policy = false) {
  if (value.schemaVersion !== 1 || value.purpose !== (policy ? POLICY_PURPOSE : PURPOSE) || value.package !== PACKAGE || value.packageVersion !== VERSION || value.platform !== 'linux') fail('SCOPE');
}
function snapshot(value, maximum, minimum = 1) {
  if (types.isProxy(value) || !Buffer.isBuffer(value)) fail('BYTES');
  let backing, offset, length;
  try {
    backing = backingGetter.call(value); offset = offsetGetter.call(value); length = lengthGetter.call(value);
  } catch { fail('BYTES'); }
  if (types.isSharedArrayBuffer(backing)) fail('BYTES');
  if (length < minimum || length > maximum) fail('LENGTH');
  // No caller methods/getters; independent, unpooled bounded storage.
  const output = Buffer.allocUnsafeSlow(length);
  output.set(new Uint8Array(backing, offset, length));
  return output;
}
function hash(bytes) { try { return createHash('sha256').update(bytes).digest('hex'); } catch { fail('HASH_FAILED'); } }
function parse(bytes, kind, validator) {
  try { return validator(parseCanonicalJsonBytes(snapshot(bytes, LIMITS[kind].maxBytes), LIMITS[kind])); }
  catch (error) { throw sanitized(error); }
}
export function validateServiceStatusNativeManifest(value) {
  const item = record(value, ['schemaVersion', 'purpose', 'package', 'packageVersion', 'platform', 'arch', 'artifacts']);
  scope(item);
  const artifacts = array(item.artifacts, 2, 2);
  return freeze({ ...item, arch: architecture(item.arch), artifacts: [identity(artifacts[0], BRIDGE, true), identity(artifacts[1], HOST, true)] });
}
export function parseServiceStatusNativeManifest(bytes) { return parse(bytes, 'manifest', validateServiceStatusNativeManifest); }
function base64(value, maximum, minimum, decodedMaximum) {
  if (typeof value !== 'string' || value.length > maximum || value.length === 0 || value.length % 4 !== 0 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) fail('BASE64');
  const bytes = Buffer.from(value, 'base64');
  if (bytes.length < minimum || bytes.length > decodedMaximum || bytes.toString('base64') !== value) fail('BASE64');
  return bytes;
}
function publicKey(item) {
  const der = base64(item.publicKeySpki, 344, 1, 256);
  try {
    const key = createPublicKey({ key: der, format: 'der', type: 'spki' });
    if (!der.equals(key.export({ format: 'der', type: 'spki' }))) fail('KEY');
    if (item.algorithm === 'ed25519' ? key.asymmetricKeyType !== 'ed25519' : key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') fail('KEY');
    return { key, fingerprint: hash(der) };
  } catch { fail('KEY'); }
}
export function validateServiceStatusNativePolicy(value) {
  const item = record(value, ['schemaVersion', 'purpose', 'authorizedPurpose', 'package', 'packageVersion', 'platform', 'architectures', 'artifacts', 'keys']);
  scope(item, true);
  if (item.authorizedPurpose !== PURPOSE) fail('SCOPE');
  const architectures = array(item.architectures, 1, 2).map(architecture);
  if (architectures.some((entry, index) => index > 0 && architectures[index - 1] >= entry)) fail('TARGET');
  const artifacts = array(item.artifacts, 2, 2);
  const ids = new Set(); const fingerprints = new Set();
  const keys = array(item.keys, 1, 8).map((value) => {
    const key = record(value, ['keyId', 'algorithm', 'publicKeySpki']);
    keyId(key.keyId); algorithm(key.algorithm);
    const { fingerprint } = publicKey(key);
    if (ids.has(key.keyId) || fingerprints.has(fingerprint)) fail('KEY');
    ids.add(key.keyId); fingerprints.add(fingerprint);
    return { ...key };
  });
  if (keys.some((key, index) => index > 0 && keys[index - 1].keyId >= key.keyId)) fail('KEY');
  return freeze({ ...item, architectures, artifacts: [identity(artifacts[0], BRIDGE, false), identity(artifacts[1], HOST, false)], keys });
}
export function parseServiceStatusNativePolicy(bytes) { return parse(bytes, 'policy', validateServiceStatusNativePolicy); }
export function validateServiceStatusNativeSignature(value) {
  const item = record(value, ['schemaVersion', 'purpose', 'keyId', 'algorithm', 'signature']);
  if (item.schemaVersion !== 1 || item.purpose !== PURPOSE) fail('SCOPE');
  keyId(item.keyId); algorithm(item.algorithm);
  base64(item.signature, 96, item.algorithm === 'ed25519' ? 64 : 8, item.algorithm === 'ed25519' ? 64 : 72);
  return freeze({ ...item });
}
export function parseServiceStatusNativeSignature(bytes) { return parse(bytes, 'signature', validateServiceStatusNativeSignature); }
function preimage(manifestBytes, policyBytes, signature) {
  return Buffer.concat([Buffer.from('GJC-SERVICE-STATUS-PRIVATE-NATIVE-V1\0', 'ascii'), canonicalJsonBytes({ algorithm: signature.algorithm, keyId: signature.keyId, manifestSha256: hash(manifestBytes), policySha256: hash(policyBytes) })]);
}
// Public-data helpers only: no selected-product or deployment authority.
export function serviceStatusNativeSignaturePreimage(manifestBytes, policyBytes, signatureValue) {
  const m = snapshot(manifestBytes, LIMITS.manifest.maxBytes);
  const t = snapshot(policyBytes, LIMITS.policy.maxBytes);
  parseServiceStatusNativeManifest(m); parseServiceStatusNativePolicy(t);
  return preimage(m, t, validateServiceStatusNativeSignature(signatureValue));
}
export function verifyServiceStatusNativeMetadata(manifestBytes, policyBytes, signatureBytes) {
  const m = snapshot(manifestBytes, LIMITS.manifest.maxBytes);
  const t = snapshot(policyBytes, LIMITS.policy.maxBytes);
  const s = snapshot(signatureBytes, LIMITS.signature.maxBytes);
  const manifest = parseServiceStatusNativeManifest(m);
  const policy = parseServiceStatusNativePolicy(t);
  const signature = parseServiceStatusNativeSignature(s);
  if (!policy.architectures.includes(manifest.arch)) fail('TARGET');
  const selected = policy.keys.find((key) => key.keyId === signature.keyId);
  if (!selected || selected.algorithm !== signature.algorithm) fail('KEY');
  const { key, fingerprint } = publicKey(selected);
  let valid;
  try { valid = verify(signature.algorithm === 'ed25519' ? null : 'sha256', preimage(m, t, signature), key, Buffer.from(signature.signature, 'base64')); }
  catch { fail('SIGNATURE'); }
  if (!valid) fail('SIGNATURE');
  return freeze({ manifest, purpose: PURPOSE, architecture: manifest.arch, manifestSha256: hash(m), policySha256: hash(t), keyId: signature.keyId, algorithm: signature.algorithm, spkiSha256: fingerprint });
}
function manifestFor(arch, bridge, host) {
  return validateServiceStatusNativeManifest({ schemaVersion: 1, purpose: PURPOSE, package: PACKAGE, packageVersion: VERSION, platform: 'linux', arch, artifacts: [{ ...BRIDGE, size: bridge.size, sha256: bridge.sha256 }, { ...HOST, size: host.size, sha256: host.sha256 }] });
}
export function encodeServiceStatusNativeMetadata(value) {
  const item = record(value, ['architecture', 'bridgeBytes', 'hostBytes']);
  const arch = architecture(item.architecture);
  const bridge = snapshot(item.bridgeBytes, MAX); const host = snapshot(item.hostBytes, MAX);
  return canonicalJsonBytes(manifestFor(arch, { size: bridge.length, sha256: hash(bridge) }, { size: host.length, sha256: hash(host) }), LIMITS.manifest);
}
function target() {
  if (process.platform !== 'linux' || !Number.isInteger(constants.O_NOFOLLOW) || !Number.isInteger(constants.O_NONBLOCK)) fail('TARGET');
  return architecture(process.arch);
}
function zeroargs(count) { if (count !== 0) fail('ARGUMENTS'); }
function acquire(path, owners) {
  return new Promise((resolve, reject) => {
    open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK, (error, fd) => {
      if (error) { reject(new PrivateNativeError('OPEN_FAILED')); return; }
      // Numeric fd ownership begins IN the callback, never after an await.
      const owner = { fd, owned: true };
      retainedOwners.add(owner); owners.push(owner);
      resolve(owner);
    });
  });
}
function stat(owner) {
  return new Promise((resolve, reject) => fstat(owner.fd, { bigint: true }, (error, value) => error ? reject(new PrivateNativeError('STAT_FAILED')) : resolve(value)));
}
function readAt(owner, buffer, length, position) {
  return new Promise((resolve, reject) => read(owner.fd, buffer, 0, length, position, (error, count) => {
    if (error) reject(new PrivateNativeError('READ_FAILED'));
    else if (!Number.isInteger(count) || count < 0 || count > length) reject(new PrivateNativeError('READ_FAILED'));
    else resolve(count);
  }));
}
function same(before, after) {
  return ['dev', 'ino', 'mode', 'nlink', 'uid', 'gid', 'size', 'mtimeNs', 'ctimeNs'].every((field) => before[field] === after[field]);
}
async function inspect(owner, maximum, collect = false, checkpoint) {
  checkpoint?.();
  const before = await stat(owner);
  checkpoint?.();
  if (!before.isFile()) fail('FILE_TYPE');
  if (before.size < 1n || before.size > BigInt(maximum)) fail('LENGTH');
  const length = Number(before.size);
  const output = collect ? Buffer.allocUnsafeSlow(length) : null;
  const buffer = Buffer.allocUnsafeSlow(Math.min(CHUNK, length));
  let hasher;
  try { hasher = createHash('sha256'); } catch { fail('HASH_FAILED'); }
  let position = 0;
  while (position < length) {
    checkpoint?.();
    const count = await readAt(owner, buffer, Math.min(buffer.length, length - position), position);
    checkpoint?.();
    if (count === 0) fail('EOF');
    try { hasher.update(buffer.subarray(0, count)); } catch { fail('HASH_FAILED'); }
    if (output) output.set(buffer.subarray(0, count), position);
    position += count;
  }
  checkpoint?.();
  const extra = await readAt(owner, buffer, 1, position);
  checkpoint?.();
  if (extra !== 0) fail('GROWTH');
  const after = await stat(owner);
  checkpoint?.();
  // Diagnostics only: these checks are NOT a global writer/lifetime proof.
  if (!same(before, after)) fail('FILE_CHANGED');
  let sha256;
  try { sha256 = hasher.digest('hex'); } catch { fail('HASH_FAILED'); }
  return { fd: owner.fd, size: length, sha256, bytes: output };
}
async function cleanup(owners, primary, failed = false) {
  const diagnostics = primary instanceof PrivateNativeError ? [...primary.cleanup] : [];
  for (let index = owners.length - 1; index >= 0; index -= 1) {
    const owner = owners[index];
    if (!owner.owned) continue;
    // Invalidate BEFORE close. EINTR is uncertain, never a reason to retry an
    // fd number which the kernel might already have reused.
    owner.owned = false;
    const fd = owner.fd; owner.fd = -1;
    try {
      await new Promise((resolve, reject) => close(fd, (error) => error ? reject(error) : resolve()));
    } catch { diagnostics.push(Object.freeze({ code: 'PRIVATE_NATIVE_CLOSE_UNCERTAIN', acquisition: index })); }
    finally { retainedOwners.delete(owner); }
  }
  if (failed || diagnostics.length) throw new PrivateNativeError(failed ? sanitized(primary).code.slice('PRIVATE_NATIVE_'.length) : 'CLEANUP_FAILED', diagnostics);
}
function detach(owners) {
  for (const owner of owners) { owner.owned = false; owner.fd = -1; retainedOwners.delete(owner); }
}
async function transaction(action, transfer = false) {
  const owners = [];
  let result;
  try { result = await action(owners); }
  catch (error) { await cleanup(owners, error, true); }
  if (transfer) {
    // All construction and freezing is complete; nothing fallible after this.
    detach(owners);
    return result;
  }
  await cleanup(owners);
  return result;
}
// Shared UNAUTHENTICATED measurement, used by both installed consumers. No
// caller can supply qualification inputs or replace the fixed products.
async function measureOwned(owners, checkpoint) {
  checkpoint?.();
  const arch = target();
  const bridgeOwner = await acquire(PATHS.bridge, owners);
  checkpoint?.();
  const hostOwner = await acquire(PATHS.host, owners);
  checkpoint?.();
  const bridge = await inspect(bridgeOwner, MAX, false, checkpoint);
  const host = await inspect(hostOwner, MAX, false, checkpoint);
  return freeze({ architecture: arch, bridge: { fd: bridge.fd, size: bridge.size, sha256: bridge.sha256 }, host: { fd: host.fd, size: host.size, sha256: host.sha256 } });
}
// UNAUTHENTICATED. On resolution the caller owns BOTH offset-zero descriptors
// immediately, before any validation or await, and must close each once.
export async function measureInstalledServiceStatusNativeProductsInternal() {
  zeroargs(arguments.length);
  return transaction(measureOwned, true);
}
export async function encodeInstalledServiceStatusNativeMetadata() {
  zeroargs(arguments.length);
  return transaction(async (owners) => {
    const measured = await measureOwned(owners);
    return canonicalJsonBytes(manifestFor(measured.architecture, measured.bridge, measured.host), LIMITS.manifest);
  });
}
export async function verifyInstalledServiceStatusNative() {
  zeroargs(arguments.length);
  return transaction(verifyInstalledOwned, true);
}
async function verifyInstalledOwned(owners, checkpoint) {
  checkpoint?.();
  target();
  const inputs = {};
  for (const kind of ['policy', 'manifest', 'signature']) {
    checkpoint?.();
    const owner = await acquire(PATHS[kind], owners);
    checkpoint?.();
    inputs[kind] = (await inspect(owner, LIMITS[kind].maxBytes, true, checkpoint)).bytes;
  }
  checkpoint?.();
  const authenticated = verifyServiceStatusNativeMetadata(inputs.manifest, inputs.policy, inputs.signature);
  checkpoint?.();
  if (authenticated.architecture !== process.arch) fail('TARGET');
  // Close metadata before measuring. Cleanup uncertainty must refuse transfer.
  await cleanup(owners);
  checkpoint?.();
  const measured = await measureOwned(owners, checkpoint);
  checkpoint?.();
  for (const [index, kind] of ['bridge', 'host'].entries()) {
    const expected = authenticated.manifest.artifacts[index];
    if (expected.size !== measured[kind].size || expected.sha256 !== measured[kind].sha256) fail('PRODUCT_MISMATCH');
  }
  return freeze({ purpose: PURPOSE, architecture: measured.architecture, manifestSha256: authenticated.manifestSha256, policySha256: authenticated.policySha256, keyId: authenticated.keyId, algorithm: authenticated.algorithm, spkiSha256: authenticated.spkiSha256, bridge: measured.bridge, host: measured.host, activation: 'not-performed' });
}
function closeHostImage(owner) {
  let explicitlyClosed = false;
  let closeErrno = null;
  try {
    const evidence = record(owner.close(), ['explicitlyClosed', 'closeErrno']);
    if (evidence.explicitlyClosed === true && evidence.closeErrno === 0) {
      explicitlyClosed = true;
      closeErrno = 0;
    } else if (evidence.explicitlyClosed === false && Number.isSafeInteger(evidence.closeErrno) &&
        evidence.closeErrno > 0 && Object.values(osConstants.errno).includes(evidence.closeErrno)) {
      closeErrno = evidence.closeErrno;
    }
  } catch {} // No exception, path, borrowed fd or guessed close result escapes.
  return Object.freeze({ attempted: true, explicitlyClosed, closeErrno });
}
// Trusted worker-thread bootstrap ONLY. The seed and its complete runtime must
// already be authenticated and lifetime-protected; being a worker is not that
// proof. This prepares H's signed, sealed image, not dependency-closure proof or
// public activation. The returned native owner stays in this isolate: never
// structured-clone it or promote a borrowed descriptor into raw-fd ownership.
export async function prepareInstalledStatusHostImageInternal(seed, budget) {
  if (isMainThread) fail('BOOTSTRAP_REQUIRED');
  if (arguments.length !== 2) fail('ARGUMENTS');
  const owners = [];
  let image = null;
  try {
    const checkpoint = () => {
      let admitted = false;
      try { admitted = budget.checkpoint().admitted === true; } catch {}
      if (!admitted) fail('ABORTED');
    };
    checkpoint();
    if (seed === null || typeof seed !== 'object' || types.isProxy(seed) || typeof seed.createSealedFile !== 'function') fail();
    const verified = await verifyInstalledOwned(owners, checkpoint);
    checkpoint();
    // Acquire native ownership before any CHECK, descriptor lookup or await.
    image = seed.createSealedFile(verified.host.fd, verified.host.size, 'command-host');
    checkpoint();
    const fd = image.descriptor();
    if (!Number.isSafeInteger(fd) || fd < 0 || fd > 0x7fffffff) fail();
    // Borrowed only: inspect is bounded and positional through EOF, and this
    // descriptor is NEVER put in the raw-fd cleanup transaction.
    const measured = await inspect({ fd }, MAX, false, checkpoint);
    checkpoint();
    if (measured.size !== verified.host.size || measured.sha256 !== verified.host.sha256) fail('PRODUCT_MISMATCH');
    // Products were acquired bridge then host. Retire host then bridge even if
    // either close is uncertain; no STOP can bypass these once-only attempts.
    await cleanup(owners);
    checkpoint();
    const transferred = image;
    image = null;
    return transferred;
  } catch (error) {
    let primary;
    try { await cleanup(owners, error, true); }
    catch (failure) { primary = sanitized(failure); }
    if (image === null) throw primary;
    const ownedImage = image;
    image = null; // Consume ownership BEFORE the sole explicit native close.
    const imageClose = closeHostImage(ownedImage);
    const diagnostics = [...primary.cleanup];
    if (!imageClose.explicitlyClosed) diagnostics.push(Object.freeze({ code: 'PRIVATE_NATIVE_CLOSE_UNCERTAIN', acquisition: 'sealed' }));
    const failure = new PrivateNativeError(primary.code.slice('PRIVATE_NATIVE_'.length), diagnostics);
    failure.imageClose = imageClose;
    throw failure;
  }
}
