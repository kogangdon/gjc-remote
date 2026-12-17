// DISPOSABLE DEVELOPMENT FIXTURE ONLY. This helper signs locally built products
// in one ordinary user's fresh /tmp installation. It does not issue P0, attest a
// loader closure, alter the public admission adapter, or qualify release code.
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open, realpath, rename, unlink } from 'node:fs/promises';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { types } from 'node:util';
import { canonicalJsonBytes, parseStrictJsonBytes, utf8Compare } from '../../shared/strict-json.js';
import { validateServiceRoles } from '../../shared/service-lifecycle-envelope.js';
import { capabilities, capabilitySignatures, contractRevision } from '../src/capabilities.js';
import { validateBuildManifest, verifyPinnedNativeBuildManifest } from '../src/native-provenance.js';
import {
  encodeServiceStatusNativeMetadata, parseServiceStatusNativeManifest,
  serviceStatusNativeSignaturePreimage, verifyServiceStatusNativeMetadata,
} from '../src/service-status-native-provenance.js';
import {
  compareControllerLoadEdges, loadCommittedControllerInventoryInternal,
  renderControllerInventoryModule, validateControllerInventory,
} from '../src/service-controller-inventory.js';

const helperPath = fileURLToPath(import.meta.url);
const sentinelName = '.gjc-status-functional-staging.json';
const claimName = '.gjc-status-functional-artifacts.claim';
const maximumProductBytes = 16 * 1024 * 1024;
const roleNames = ['management', 'bot', 'recovery', 'daemon', 'system'];
const generatedPath = 'native-control/src/service-controller-private-inventory.generated.js';
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const commitment = (bytes) => ({ byteLength: bytes.length, sha256: sha256(bytes) });

class DevelopmentArtifactRefusal extends Error {
  constructor(reason) {
    const code = `DEVELOPMENT_STATUS_ARTIFACTS_${reason}`;
    super(code);
    this.code = code;
  }
}
function refuse(reason) { throw new DevelopmentArtifactRefusal(reason); }
function record(value, keys) {
  if (value === null || typeof value !== 'object' || types.isProxy(value) ||
      Object.getPrototypeOf(value) !== Object.prototype || Reflect.ownKeys(value).length !== keys.length) refuse('INPUT');
  const result = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) refuse('INPUT');
    result[key] = descriptor.value;
  }
  return result;
}
function frozen(value) {
  if (value !== null && typeof value === 'object') {
    for (const child of Object.values(value)) frozen(child);
    Object.freeze(value);
  }
  return value;
}
function same(left, right) {
  return ['dev', 'ino', 'mode', 'nlink', 'uid', 'gid', 'size', 'mtimeNs', 'ctimeNs']
    .every((key) => left[key] === right[key]);
}
function inside(root, path) {
  const name = relative(root, path);
  return name !== '' && !name.startsWith('../') && !isAbsolute(name);
}
async function absent(path) {
  try { await lstat(path); } catch (error) {
    if (error?.code === 'ENOENT') return;
    refuse('PATH');
  }
  refuse('EXISTS');
}
async function readRegular(path, maximum, expected) {
  const named = await lstat(path, { bigint: true });
  if (!named.isFile() || named.size < 1n || named.size > BigInt(maximum)) refuse('FILE');
  if (expected && (named.uid !== BigInt(expected.uid) || named.gid !== BigInt(expected.gid) ||
      (named.mode & 0o022n) !== 0n)) refuse('OWNER');
  let handle;
  try {
    handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const before = await handle.stat({ bigint: true });
    if (!before.isFile() || !same(named, before)) refuse('CHANGED');
    const bytes = Buffer.alloc(Number(before.size) + 1);
    let length = 0;
    while (length < bytes.length) {
      const { bytesRead } = await handle.read(bytes, length, Math.min(65536, bytes.length - length), length);
      if (bytesRead === 0) break;
      length += bytesRead;
    }
    const after = await handle.stat({ bigint: true });
    const finalNamed = await lstat(path, { bigint: true });
    if (BigInt(length) !== before.size || !same(before, after) || !same(before, finalNamed)) refuse('CHANGED');
    return { bytes: bytes.subarray(0, length), stat: before };
  } finally {
    // No close retry: errors leave this disposable installation unusable.
    if (handle) await handle.close();
  }
}
function elf(bytes, architecture, kind) {
  const machine = architecture === 'x64' ? 62 : 183;
  if (bytes.length < 64 || !bytes.subarray(0, 4).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46])) ||
      bytes[4] !== 2 || bytes[5] !== 1 || bytes[6] !== 1 || bytes.readUInt16LE(18) !== machine ||
      ![2, 3].includes(bytes.readUInt16LE(16)) || (kind === 'native-addon' && bytes.readUInt16LE(16) !== 3)) refuse('ELF');
}
async function stagingGuard(options) {
  const input = record(options, ['root', 'managementUid', 'managementGid', 'roles']);
  const uid = process.getuid(), gid = process.getgid();
  if (uid === 0 || uid !== process.geteuid() || gid !== process.getegid() ||
      !Number.isSafeInteger(input.managementUid) || input.managementUid < 1 || input.managementUid > 0x7fffffff ||
      !Number.isSafeInteger(input.managementGid) || input.managementGid < 1 || input.managementGid > 0x7fffffff ||
      input.managementUid !== uid || input.managementGid !== gid || process.getgroups().some((group) => group !== gid)) refuse('IDENTITY');
  const roles = record(input.roles, roleNames);
  for (const name of roleNames) roles[name] = record(roles[name], ['kind', 'value']);
  validateServiceRoles(roles, 'linux');
  if (roles.management.value !== `uid:${uid}`) refuse('IDENTITY');
  if (typeof input.root !== 'string' || !/^\/tmp\/gjc-status-functional-[A-Za-z0-9_-]{6,64}$/.test(input.root) ||
      input.root !== resolve(input.root) || await realpath(input.root) !== input.root) refuse('ROOT');
  const root = input.root;
  const identity = await lstat(root, { bigint: true });
  if (!identity.isDirectory() || identity.uid !== BigInt(uid) || identity.gid !== BigInt(gid) ||
      (identity.mode & 0o7777n) !== 0o700n) refuse('ROOT');
  await absent(join(root, '.git'));
  if (helperPath !== join(root, 'native-control/test-fixtures/service-status-development-artifacts.mjs') ||
      typeof process.argv[1] !== 'string' || !inside(root, resolve(process.argv[1]))) refuse('COPY');
  const guard = {
    root, uid, gid, roles, identity,
    async checkRoot() {
      const current = await lstat(root, { bigint: true });
      if (!current.isDirectory() || current.dev !== identity.dev || current.ino !== identity.ino ||
          current.uid !== identity.uid || current.gid !== identity.gid || current.mode !== identity.mode ||
          await realpath(root) !== root) refuse('ROOT_CHANGED');
    },
    async path(name) {
      await this.checkRoot();
      const path = join(root, name);
      if (!inside(root, path) || path !== resolve(path)) refuse('PATH');
      let current = root;
      for (const part of relative(root, dirname(path)).split('/')) {
        if (!part || part === '.') continue;
        current = join(current, part);
        const entry = await lstat(current, { bigint: true });
        if (!entry.isDirectory() || entry.uid !== BigInt(uid) || entry.gid !== BigInt(gid) ||
            (entry.mode & 0o022n) !== 0n) refuse('DIRECTORY');
      }
      return path;
    },
    async read(name, maximum = 1024 * 1024) {
      return readRegular(await this.path(name), maximum, this);
    },
  };
  // Both files must be real copied files, not links back into the real checkout.
  for (const path of [helperPath, resolve(process.argv[1])]) {
    const name = relative(root, path);
    const copied = await guard.read(name, 4 * 1024 * 1024);
    if (copied.stat.nlink !== 1n || await realpath(path) !== path) refuse('COPY');
  }
  const sentinel = await guard.read(sentinelName, 4096);
  if ((sentinel.stat.mode & 0o7777n) !== 0o600n || sentinel.stat.nlink !== 1n) refuse('SENTINEL');
  const receipt = record(parseStrictJsonBytes(sentinel.bytes, { maxBytes: 4096, maxDepth: 4, maxNodes: 32 }), [
    'schemaVersion', 'kind', 'rootDevice', 'rootInode', 'stagingPid', 'managementUid', 'managementGid', 'sourceCommit',
  ]);
  if (receipt.schemaVersion !== 1 || receipt.kind !== 'gjc-status-functional-disposable' ||
      receipt.rootDevice !== identity.dev.toString() || receipt.rootInode !== identity.ino.toString() ||
      receipt.stagingPid !== process.pid || receipt.managementUid !== uid || receipt.managementGid !== gid ||
      typeof receipt.sourceCommit !== 'string' || !/^[0-9a-f]{40}$/.test(receipt.sourceCommit)) refuse('SENTINEL');
  guard.sourceCommit = receipt.sourceCommit;
  await absent(await guard.path(generatedPath));
  // The first write follows every disposable/identity/copy/sentinel check. The
  // claim remains on success OR failure: only the staging owner may discard root.
  const claim = await open(await guard.path(claimName), constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try { await claim.writeFile(canonicalJsonBytes(receipt)); await claim.sync(); }
  finally { await claim.close(); }
  return guard;
}
async function publish(guard, name, bytes) {
  const path = await guard.path(name);
  try {
    const existing = await lstat(path, { bigint: true });
    if (!existing.isFile() || existing.uid !== BigInt(guard.uid) || existing.gid !== BigInt(guard.gid)) refuse('OUTPUT');
  } catch (error) { if (error?.code !== 'ENOENT') throw error; }
  const temporary = `${path}.functional-${randomBytes(12).toString('hex')}`;
  let handle;
  let created = false;
  let published = false;
  try {
    handle = await open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    created = true;
    await handle.writeFile(bytes);
    await handle.chmod(0o444);
    await handle.sync();
    const owned = handle;
    handle = null;
    await owned.close();
    await guard.path(name);
    await rename(temporary, path); // Replaces only the disposable named entry, never its old inode.
    published = true;
  } finally {
    if (handle) await handle.close();
    if (created && !published) await unlink(temporary);
  }
  const checked = await guard.read(name, Math.max(bytes.length, 1));
  if (!checked.bytes.equals(bytes)) refuse('OUTPUT');
}
async function inventory(guard) {
  // Deliberately a measured fixture graph of the required composition/images,
  // NOT an inventory issuer or complete JS/ELF/runtime dependency attestation.
  const declarations = [
    ['bootstrap', 'native-control/src/service-linux-status-bootstrap.js', 'javascript'],
    ['worker', 'native-control/src/service-status-worker-entrypoint.js', 'javascript'],
    ['execution', 'native-control/src/service-linux-status-execution.js', 'javascript'],
    ['launcher', 'native-control/src/service-status-host-launch.js', 'javascript'],
    ['private-verifier', 'native-control/src/service-status-native-provenance.js', 'javascript'],
    ['private-policy-binding', 'native-control/src/service-status-native-policy-binding.js', 'javascript'],
    ['controller-native-verifier', 'native-control/src/service-controller-native-provenance.js', 'javascript'],
    ['inventory-reader', 'native-control/src/service-controller-inventory.js', 'javascript'],
    ['canonical-verifier', 'native-control/src/native-provenance.js', 'javascript'],
    ['capabilities', 'native-control/src/capabilities.js', 'javascript'],
    ['strict-json', 'shared/strict-json.js', 'javascript'],
    ['host', 'native-control/build/Release/service-status-host', 'elf'],
    ['bridge', 'native-control/build/Release/service-status-bridge.node', 'native-addon'],
    ['canonical-addon', 'native-control/build/Release/native_control.node', 'native-addon'],
    ['canonical-manifest', 'native-control/build/Release/native-control.manifest.json', 'package-metadata'],
    ['canonical-signature', 'native-control/build/Release/native-control.manifest.json.sig', 'package-metadata'],
    ['canonical-policy', 'native-control/release-keys/trusted.json', 'package-metadata'],
    ['private-manifest', 'native-control/build/Release/service-status-native.manifest.json', 'package-metadata'],
    ['private-signature', 'native-control/build/Release/service-status-native.manifest.json.sig', 'package-metadata'],
    ['private-policy', 'native-control/release-keys/service-status-native-policy.json', 'package-metadata'],
    ['native-package', 'native-control/package.json', 'package-metadata'],
    ['shared-package', 'shared/package.json', 'package-metadata'],
  ];
  const objects = [];
  for (const [id, path, kind] of declarations) {
    const measured = await guard.read(path, maximumProductBytes);
    objects.push({ id, root: 'controller', path, kind, ...commitment(measured.bytes) });
  }
  for (const [id, path] of [['command', '/usr/bin/systemctl'], ['node', await realpath(process.execPath)]]) {
    const measured = await readRegular(path, 128 * 1024 * 1024);
    elf(measured.bytes, process.arch, 'elf');
    if ((measured.stat.mode & 0o111n) === 0n || (measured.stat.mode & 0o6022n) !== 0n ||
        (id === 'command' && measured.stat.uid !== 0n)) refuse('SYSTEM_EXECUTABLE');
    objects.push({ id, root: 'system', path: path.slice(1), kind: 'elf', ...commitment(measured.bytes) });
  }
  const edge = (from, to, mechanism, specifier) => ({ from, to, mechanism, specifier });
  const value = validateControllerInventory({
    schemaVersion: 2, kind: 'gjc-remote-controller-private-code-inventory', purpose: 'linux-status-controller-private',
    target: { platform: 'linux', architecture: process.arch }, controllerRelease: { sourceCommit: guard.sourceCommit },
    objects: objects.sort((a, b) => utf8Compare(a.id, b.id)),
    actors: { bootstrap: 'bootstrap', worker: 'worker', host: 'host', command: 'command' },
    bridge: 'bridge', nativeAddon: { addon: 'canonical-addon', manifest: 'canonical-manifest', signature: 'canonical-signature' },
    loadEdges: [
      edge('bootstrap', 'execution', 'import', './service-linux-status-execution.js'),
      edge('bootstrap', 'bridge', 'dlopen', '../build/Release/service-status-bridge.node'),
      edge('bootstrap', 'node', 'interpreter', process.execPath),
      edge('execution', 'launcher', 'import', './service-status-host-launch.js'),
      edge('execution', 'private-verifier', 'import', './service-status-native-provenance.js'),
      edge('execution', 'inventory-reader', 'import', './service-controller-inventory.js'),
      edge('launcher', 'host', 'exec', '/proc/self/fd/4'),
      edge('launcher', 'worker', 'exec', './service-status-worker-entrypoint.js'),
      edge('worker', 'bridge', 'dlopen', '/proc/self/fd/5'),
      edge('worker', 'canonical-addon', 'dlopen', '/proc/self/fd/6'),
      edge('worker', 'canonical-verifier', 'import', './native-provenance.js'),
      edge('worker', 'private-policy-binding', 'import', './service-status-native-policy-binding.js'),
      edge('worker', 'controller-native-verifier', 'import', './service-controller-native-provenance.js'),
      edge('worker', 'node', 'interpreter', '/proc/self/exe'),
      edge('private-verifier', 'canonical-verifier', 'import', './native-provenance.js'),
      edge('private-verifier', 'private-policy-binding', 'import', './service-status-native-policy-binding.js'),
      edge('private-verifier', 'controller-native-verifier', 'import', './service-controller-native-provenance.js'),
      edge('private-verifier', 'strict-json', 'import', '@gjc-remote/shared/strict-json'),
      edge('controller-native-verifier', 'canonical-verifier', 'import', './native-provenance.js'),
      edge('controller-native-verifier', 'capabilities', 'import', './capabilities.js'),
      edge('controller-native-verifier', 'strict-json', 'import', '@gjc-remote/shared/strict-json'),
      edge('canonical-verifier', 'capabilities', 'import', './capabilities.js'),
      edge('canonical-verifier', 'strict-json', 'import', '@gjc-remote/shared/strict-json'),
      edge('inventory-reader', 'strict-json', 'import', '@gjc-remote/shared/strict-json'),
      edge('host', 'command', 'exec', '/usr/bin/systemctl'),
    ].sort(compareControllerLoadEdges),
    profileRequirements: ['disposable-development-only', 'not-closure-authority'],
  }, { platform: 'linux', architecture: process.arch });
  const wrapper = Buffer.from(renderControllerInventoryModule(value));
  await publish(guard, generatedPath, wrapper);
  const wrapperSha256 = sha256(wrapper);
  await loadCommittedControllerInventoryInternal(wrapperSha256);
  return wrapperSha256;
}

// Caller must stage this helper AND its caller script in root, then write a
// 0600 sentinel with schemaVersion=1, kind=gjc-status-functional-disposable,
// decimal rootDevice/rootInode, stagingPid=process.pid, managementUid/Gid and
// the sourceCommit copied. This is an accident-prevention guard, not P0 trust.
export async function prepareDevelopmentStatusArtifacts(options) {
  try {
    if (arguments.length !== 1 || process.platform !== 'linux' || !['x64', 'arm64'].includes(process.arch) ||
        !Number.isInteger(constants.O_NOFOLLOW) || !Number.isInteger(constants.O_NONBLOCK)) refuse('PLATFORM');
    const guard = await stagingGuard(options);
    const policyBinding = await guard.read('native-control/src/service-status-native-policy-binding.js');
    if (!policyBinding.bytes.equals(Buffer.from("export const serviceStatusNativePolicyBinding = 'production';\n"))) {
      refuse('POLICY_BINDING');
    }
    const packageBytes = (await guard.read('native-control/package.json')).bytes;
    const packageJson = parseStrictJsonBytes(packageBytes);
    const products = {};
    for (const [kind, path] of [
      ['addon', 'native-control/build/Release/native_control.node'],
      ['bridge', 'native-control/build/Release/service-status-bridge.node'],
      ['host', 'native-control/build/Release/service-status-host'],
    ]) {
      const measured = await guard.read(path, maximumProductBytes);
      elf(measured.bytes, process.arch, kind === 'host' ? 'elf' : 'native-addon');
      products[kind] = measured.bytes;
    }
    const canonicalManifest = {
      contractVersion: 5, contractRevision, package: packageJson.name, version: packageJson.version,
      napi: 8, platform: 'linux', arch: process.arch, addon: 'native_control.node', sha256: sha256(products.addon),
      capabilities, capabilitySignatures,
    };
    if (!validateBuildManifest(canonicalManifest, packageJson, products.addon, 'linux', process.arch)) refuse('CANONICAL_METADATA');
    const canonicalManifestBytes = canonicalJsonBytes(canonicalManifest);
    const privateManifestBytes = encodeServiceStatusNativeMetadata({
      architecture: process.arch, bridgeBytes: products.bridge, hostBytes: products.host,
    });
    const privateManifest = parseServiceStatusNativeManifest(privateManifestBytes);
    // Never export/store a private key. Only fresh public keys and signatures
    // leave these local KeyObjects, and only into the claimed disposable root.
    const canonicalKey = generateKeyPairSync('ed25519');
    const privateKey = generateKeyPairSync('ed25519');
    const canonicalPublic = canonicalKey.publicKey.export({ type: 'spki', format: 'der' });
    const privatePublic = privateKey.publicKey.export({ type: 'spki', format: 'der' });
    if (canonicalPublic.equals(privatePublic)) refuse('DISTINCT_KEYS');
    const canonicalKeyId = `functional-canonical-${sha256(canonicalPublic).slice(0, 16)}`;
    const privateKeyId = `functional-private-${sha256(privatePublic).slice(0, 16)}`;
    // The canonical policy's existing PEM format permits escaped newlines; it
    // is intentionally not the private policy's strict canonical JSON format.
    const canonicalPolicyBytes = Buffer.from(`${JSON.stringify({ version: 1, keys: [{
      keyId: canonicalKeyId, algorithm: 'ed25519', publicKeyPem: canonicalKey.publicKey.export({ type: 'spki', format: 'pem' }),
    }] })}\n`);
    const canonicalSignatureBytes = canonicalJsonBytes({
      keyId: canonicalKeyId, algorithm: 'ed25519',
      signature: sign(null, canonicalManifestBytes, canonicalKey.privateKey).toString('base64'),
    });
    const privatePolicyBytes = canonicalJsonBytes({
      schemaVersion: 1, purpose: 'gjc.service-status.private-native-policy/v1', authorizedPurpose: privateManifest.purpose,
      package: privateManifest.package, packageVersion: privateManifest.packageVersion, platform: 'linux',
      architectures: [process.arch], artifacts: privateManifest.artifacts.map(({ size, sha256: digest, ...identity }) => identity),
      keys: [{ keyId: privateKeyId, algorithm: 'ed25519', publicKeySpki: privatePublic.toString('base64') }],
    });
    const privateSignature = {
      schemaVersion: 1, purpose: privateManifest.purpose, keyId: privateKeyId, algorithm: 'ed25519',
      // Shape-only input to the maintained preimage API, never published or
      // verified as an authentication result. Replaced by the real signature.
      signature: Buffer.alloc(64).toString('base64'),
    };
    privateSignature.signature = sign(null,
      serviceStatusNativeSignaturePreimage(privateManifestBytes, privatePolicyBytes, privateSignature), privateKey.privateKey).toString('base64');
    const privateSignatureBytes = canonicalJsonBytes(privateSignature);
    verifyServiceStatusNativeMetadata(privateManifestBytes, privatePolicyBytes, privateSignatureBytes);
    for (const [path, bytes] of [
      ['native-control/release-keys/trusted.json', canonicalPolicyBytes],
      ['native-control/build/Release/native-control.manifest.json', canonicalManifestBytes],
      ['native-control/build/Release/native-control.manifest.json.sig', canonicalSignatureBytes],
      ['native-control/release-keys/service-status-native-policy.json', privatePolicyBytes],
      ['native-control/build/Release/service-status-native.manifest.json', privateManifestBytes],
      ['native-control/build/Release/service-status-native.manifest.json.sig', privateSignatureBytes],
    ]) await publish(guard, path, bytes);
    const canonical = verifyPinnedNativeBuildManifest({
      manifestBytes: canonicalManifestBytes, signatureBytes: canonicalSignatureBytes, packageBytes,
      bundledTrustBytes: canonicalPolicyBytes, platform: 'linux', architecture: process.arch,
    });
    if (canonical.addonSha256 !== sha256(products.addon)) refuse('CANONICAL_METADATA');
    const inventoryWrapperSha256 = await inventory(guard);
    const binding = {
      roles: guard.roles, managementGid: guard.gid, inventoryWrapperSha256,
      privatePolicy: commitment(privatePolicyBytes), canonicalPolicy: commitment(canonicalPolicyBytes),
    };
    const generation = sha256(canonicalJsonBytes({
      kind: 'gjc-status-functional-development-generation', sourceCommit: guard.sourceCommit,
      rootDevice: guard.identity.dev.toString(), rootInode: guard.identity.ino.toString(), ...binding,
    }));
    await guard.checkRoot();
    return frozen({ generation, ...binding });
  } catch (error) {
    if (error instanceof DevelopmentArtifactRefusal) throw error;
    // No raw paths, request values, key objects, signatures or loader errors.
    refuse('PREPARATION_FAILED');
  }
}
