// Offline, nonprivileged G004 candidate construction. No process dispatcher,
// guest mutation, service operation or approval producer lives in this module.
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { constants, lstatSync, readFileSync } from 'node:fs';
import { chmod, lstat, mkdir, open, readdir, readlink, realpath, symlink } from 'node:fs/promises';
import { dirname, isAbsolute, join, posix, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isBuiltin, Module } from 'node:module';
import { canonicalJsonBytes, parseCanonicalJsonBytes, parseStrictJsonBytes, utf8Compare } from '../shared/strict-json.js';
import { serviceKeyForTarget, validateServiceRoles } from '../shared/service-lifecycle-envelope.js';
import { verifyPinnedDeploymentProvenance } from '../native-control/src/deployment-provenance.js';
import { verifyPinnedNativeBuildManifest } from '../native-control/src/native-provenance.js';
import { inspectApplicationArchive, consumeApplicationArchive } from '../native-control/src/service-archive.js';
import { matchesLinuxFirstInstallRelease, verifyLinuxFirstInstallRelease } from '../native-control/scripts/build-service-release.mjs';
import { parseControllerInventorySpecification, verifyControllerInventoryStaging } from '../native-control/scripts/build-controller-inventory.mjs';
import { compareControllerLoadEdges, renderControllerInventoryModule, validateFirstInstallGraph } from '../native-control/src/service-controller-inventory.js';
import { encodeServiceStatusNativeMetadata, parseServiceStatusNativeManifest, serviceStatusNativeSignaturePreimage, verifyServiceStatusNativeMetadata } from '../native-control/src/service-status-native-provenance.js';
import { CONTROLLER_NATIVE_PURPOSE, controllerNativeContract, controllerNativeSignaturePreimage, verifyControllerNativeBuildManifest } from '../native-control/src/service-controller-native-provenance.js';
import { inspectPinnedVendorRoutes, pinnedVendorPackagePath, provePinnedWsPeerAbsence, verifyPinnedVendorMetadata } from './linux-first-install-vendor-routes.mjs';
import { firstInstallCopySha256 } from './linux-first-install-copy.mjs';
import { renderFirstInstallNetworkTemplate } from '../native-control/src/service-linux-first-install-scope.js';

export const FIRST_INSTALL_FIXED = Object.freeze({
  guest: 'gjc-issue240-first-install', generationPath: '/opt/gjc-first-install/g003-first-install-v1',
  platform: 'linux', architecture: 'x64', version: '0.4.0-rc.15', sequence: 15,
  nodeVersion: '26.12.1',
  applicationFingerprint: '7fcce1e7e07fcd4e06ff2ba74c6cec3990d10431ea65692575f9bdfb4b499b2e',
  archiveSha256: '6c4fd377c178a2c474e2196fb6bfe827739dbbe0a383f336441e9678562bed7d',
  manifestName: 'gjc-remote-service-linux-x64.manifest.json',
  signatureName: 'gjc-remote-service-linux-x64.manifest.json.sig',
  archiveName: 'gjc-remote-service-0.4.0-rc.15-linux-x64.tar.gz',
});
const jsonLimits = { maxBytes: 16 * 1024 * 1024, maxDepth: 32, maxNodes: 500000 };
const sourceRoot = dirname(dirname(fileURLToPath(import.meta.url)));
const generated = 'native-control/src/service-controller-private-inventory.generated.js';
const specificationPath = 'native-control/src/service-status-code-specification.json';
const controllerPolicy = 'native-control/controller-keys/canonical-policy.json';
const controllerManifest = 'native-control/controller-metadata/native-control.manifest.json';
const privatePolicy = 'native-control/controller-keys/service-status-native-policy.json';
const privateManifest = 'native-control/controller-metadata/service-status-native.manifest.json';
const originalDaemonTemplate = 'native-control/src/systemd/gjc-remote-daemon@.service';
const originalBotTemplate = 'native-control/src/systemd/gjc-remote-bot.service';
const networkModule = 'native-control/src/service-linux-first-install-network.js';
const stagedDaemonTemplate = 'first-install/systemd/gjc-remote-daemon@.service';
const policyBindingPath = 'native-control/src/service-status-native-policy-binding.js';
const platformBindingPath = 'native-control/src/service-platform-dependencies.js';
const platformBindingFixture = 'native-control/test-fixtures/first-install-platform-dependencies.mjs';
const installSlot = 'native-control/src/service-linux-first-installation.js';
const installTemplate = 'native-control/test-fixtures/service-linux-first-installation.template.mjs';
const controllerFdSource = 'native-control/src/service-linux-first-install-adapter.js';
const controllerFdTarget = 'native-control/build/Release/native_control.node';
const launcherPath = 'native-control/scripts/install-linux.sh';
const launcherSha256 = 'b2cb9af5c06f82cf676714a0ea4430d59571ba66eb893da43c22fe52412ab90c';
const stateExecutor = 'native-control/src/service-linux-host-state-executor.js';
const stateExecutorSha256 = 'c6896998362ea1488a72d99ff46f7428866ce7b3b98ddb878411eb599f940e2b';
const stateHelper = 'native-control/build/Release/service-host-state';
const peerEntrypoint = 'native-control/test-fixtures/service-linux-install-peer.mjs';
const stateCommand = `${FIRST_INSTALL_FIXED.generationPath}/controller/${stateHelper}`;
const peerWsFiles = new Map([
  ['bot/node_modules/ws/package.json', '584ce6e7516587ba249dc910b0c04e2753f6b3f451fc3a5bc324f7735bdacc71'],
  ['bot/node_modules/ws/wrapper.mjs', 'fe154662301fd558f935f9c217fccbe7a7dac02ff39e648a000589403ff27c7f'],
  ['bot/node_modules/ws/LICENSE', '2b29dcfe0d6471f7e8c92c5fb38c9f93edee10330937055440192f1832b1ecef'],
  ['bot/node_modules/ws/lib/buffer-util.js', '9e8243bcf5123e807c59cc69cef9c2d020b7826b0a914aa70d03a9a956098ba1'],
  ['bot/node_modules/ws/lib/validation.js', '9d7c579b843d642b2bb7b6e871069bf59d255ce9c50becd83ee5bb9b670f43e7'],
]);
const managerCommands = new Map([
  ['/usr/bin/systemctl', 'SYSTEMCTL'], ['/usr/bin/journalctl', 'JOURNALCTL'], ['/usr/bin/busctl', 'BUSCTL'],
]);
const systemCommands = new Set(['/usr/bin/getent', '/usr/bin/setpriv', ...managerCommands.keys()]);
export const FIRST_INSTALL_LOADER = Object.freeze({
  kind: 'linux-x64-administered-os-v1', environment: 'closed',
  system: 'admin-managed-protected', stagedSystem: 'elf-compatibility-reference',
});
const declaredRoots = Object.freeze({
  controller: `${FIRST_INSTALL_FIXED.generationPath}/controller`,
  system: `${FIRST_INSTALL_FIXED.generationPath}/system`,
  systemPurpose: FIRST_INSTALL_LOADER.stagedSystem,
});
const controllerFdRoute = '/proc/self/fd/${fd}';
const controllerFdInvariant = Object.freeze({
  sourceSha256: 'cc8b543a55c2370c8f6cbf4b9425b77319798602c1fb9384dc96a9f547625e59',
  loadController: '0b240e582161fc024fd46c28cc4b07f29c85875f8b22f4420a0295de0c591eea',
  protectedFile: '99bddd9dd2752facbccc556c4a668cf87aef07e2004ce47657196f099f2e9c99',
  matchesBytes: 'cdaf69ff18e00a22e9e3b337805256dbc2cc7be2ffa879292c28cfda96e636d9',
});
export function firstInstallPolicyBindingBytes() {
  return Buffer.from("export const serviceStatusNativePolicyBinding = 'g004-controller';\n");
}
const externalInputsRequired = ['operator-authorization-and-independent-review', 'protected-launcher-and-exact-copy-sha256',
  'admin-managed-protected-os-resolution-and-clean-pre-bash-launch', 'bun-1.4.2-runtime-provenance-and-options',
  'real-role-peer-permission-and-virgin-baseline-evidence', 'protected-environment-and-live-peer-network-evidence', 'separate-original-pidfd-stop-approval'];
const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const hashJson = (value) => hash(canonicalJsonBytes(value, jsonLimits));
const commitment = (bytes) => ({ byteLength: bytes.length, sha256: hash(bytes) });
export const FIRST_INSTALL_ECMA_PARSER = Object.freeze({
  package: '@babel/parser', version: '7.29.7',
  lockIntegrity: 'sha512-hnORnjP/1P/zFEndoeX+n+t1RwWRJiJpM/jO7FW32Kn9r5+sJB2JWOdYo4L6k78j15eCwY3Gm/7364B1EMwtNg==',
  packageSha256: '808c30900ff9e55aafff6361e55c21a39556bdcd2d349e0474fde1e985d855af',
  entrySha256: '201724d1415df7749087d9d6e88af50f2bcafe2eb68dfbe9347f49d3361ff426',
  referenceArchiveSha256: FIRST_INSTALL_FIXED.archiveSha256,
  scope: 'offline-preparation-tooling-only-not-controller-runtime',
});
export function verifyFirstInstallParserBytes(packageBytes, sourceBytes) {
  try {
    if (!Buffer.isBuffer(packageBytes) || !Buffer.isBuffer(sourceBytes) || packageBytes.length !== 1382 || sourceBytes.length !== 512666 ||
        hash(packageBytes) !== FIRST_INSTALL_ECMA_PARSER.packageSha256 || hash(sourceBytes) !== FIRST_INSTALL_ECMA_PARSER.entrySha256) throw Error();
    const pkg = JSON.parse(packageBytes);
    if (pkg.name !== FIRST_INSTALL_ECMA_PARSER.package || pkg.version !== FIRST_INSTALL_ECMA_PARSER.version || pkg.main !== './lib/index.js') throw Error();
    return FIRST_INSTALL_ECMA_PARSER;
  } catch { fail('FIRST_INSTALL_PARSER_UNAVAILABLE', ['pinned-babel-parser-7-29-7-bytes']); }
}
let ecmaParser = null;
function loadEcmaParser() {
  if (ecmaParser) return ecmaParser;
  try {
    const packagePath = join(sourceRoot, 'node_modules/@babel/parser/package.json');
    const entryPath = join(sourceRoot, 'node_modules/@babel/parser/lib/index.js');
    for (const path of [packagePath, entryPath]) if (!lstatSync(path).isFile()) throw Error();
    const packageBytes = readFileSync(packagePath, { flag: constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) });
    const sourceBytes = readFileSync(entryPath, { flag: constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) });
    verifyFirstInstallParserBytes(packageBytes, sourceBytes);
    // Babel's pinned bundled entry has no runtime requires. Compile those
    // already checked bytes, not a re-opened path or a require-cache substitute.
    const loaded = new Module(entryPath);
    loaded.filename = entryPath; loaded.paths = [];
    loaded._compile(sourceBytes.toString('utf8'), entryPath);
    if (typeof loaded.exports.parse !== 'function') throw Error();
    ecmaParser = loaded.exports.parse;
    return ecmaParser;
  } catch { fail('FIRST_INSTALL_PARSER_UNAVAILABLE', ['pinned-babel-parser-7-29-7-bytes']); }
}
function fail(code, missing = [], unresolved = []) {
  throw Object.assign(new Error(code), { code, missing: Object.freeze(missing), unresolved: Object.freeze(unresolved) });
}
function exact(value, keys, code = 'FIRST_INSTALL_INPUT_INVALID') {
  if (!value || Object.getPrototypeOf(value) !== Object.prototype || Reflect.ownKeys(value).length !== keys.length ||
      keys.some((key) => { const d = Object.getOwnPropertyDescriptor(value, key); return !d?.enumerable || !Object.hasOwn(d, 'value'); })) fail(code);
  return value;
}
function pathName(value) {
  if (typeof value !== 'string' || !value || value.length > 4096 || /[\\:\x00-\x20]/.test(value) ||
      value.startsWith('/') || value.split('/').some((part) => !part || part === '.' || part === '..')) fail('FIRST_INSTALL_PATH_INVALID');
  return value;
}
function sortedUnique(values) {
  return values.every((value, index) => index === 0 || utf8Compare(values[index - 1], value) < 0);
}
function noOverlap(a, b) { return a !== b && !a.startsWith(`${b}/`) && !b.startsWith(`${a}/`); }
function same(a, b) { return ['dev', 'ino', 'mode', 'nlink', 'uid', 'gid', 'size', 'mtimeNs', 'ctimeNs'].every((key) => a[key] === b[key]); }
async function platformSlotReferences(originalRoot, stagingRoot) {
  await directory(originalRoot); await directory(stagingRoot);
  if (!noOverlap(originalRoot, stagingRoot)) fail('FIRST_INSTALL_ORIGINAL_REFERENCE_REQUIRED');
  for (const name of [platformBindingPath, platformBindingFixture]) {
    if (await realpath(join(originalRoot, name)) !== join(originalRoot, name)) fail('FIRST_INSTALL_PLATFORM_BINDING_INVALID');
  }
  const original = await regular(join(originalRoot, platformBindingPath), 65536);
  const fixture = await regular(join(originalRoot, platformBindingFixture), 65536);
  if ((original.mode & 0o022) || (fixture.mode & 0o022) ||
      inspectFirstInstallJavascript(fixture.bytes.toString('utf8'), platformBindingFixture).length !== 0) {
    fail('FIRST_INSTALL_PLATFORM_BINDING_INVALID');
  }
  return { original, fixture };
}
// Only this exact reviewed slot uses emitted bytes during source discovery.
// Every other importer is read unchanged, so another caller's index/Windows
// dependency is never suppressed by a path-name exclusion.
export async function readFirstInstallDiscoveryJavascript({ originalRoot, controllerRoot, path }) {
  pathName(path);
  const actual = await regular(join(controllerRoot, path));
  if (path !== platformBindingPath) return actual;
  const references = await platformSlotReferences(originalRoot, controllerRoot);
  if (actual.mode !== references.original.mode || !actual.bytes.equals(references.original.bytes)) fail('FIRST_INSTALL_PLATFORM_BINDING_INVALID');
  return { bytes: references.fixture.bytes, mode: 0o444,
    copiedSource: { mode: actual.mode, ...commitment(actual.bytes) }, emittedFrom: platformBindingFixture };
}
// Private offline transformation: both inputs must be distinct canonical owned
// trees. The receipt records reviewed original and exact maintained fixture
// bytes; it never brands or admits the resulting installation.
export async function bindFirstInstallPlatformSlot({ originalRoot, stagingRoot, copiedTree, create = false }) {
  const { original, fixture } = await platformSlotReferences(originalRoot, stagingRoot);
  const copied = copiedTree.find((file) => file.path === platformBindingPath && file.kind === 'file');
  if (!copied || copied.mode !== original.mode || copied.byteLength !== original.bytes.length ||
      copied.sha256 !== hash(original.bytes)) fail('FIRST_INSTALL_PLATFORM_BINDING_INVALID');
  const path = join(stagingRoot, platformBindingPath);
  if (await realpath(path) !== path) fail('FIRST_INSTALL_PLATFORM_BINDING_INVALID');
  if (create) {
    const actual = await regular(path, 65536);
    if (actual.mode !== original.mode || !actual.bytes.equals(original.bytes)) fail('FIRST_INSTALL_PLATFORM_BINDING_INVALID');
    const handle = await open(path, constants.O_WRONLY | constants.O_NOFOLLOW);
    try {
      const before = await handle.stat({ bigint: true });
      if (!before.isFile() || before.nlink !== 1n) fail('FIRST_INSTALL_PLATFORM_BINDING_INVALID');
      await handle.truncate(0); await handle.writeFile(fixture.bytes); await handle.chmod(0o444); await handle.sync();
    } finally { await handle.close(); }
  }
  const staged = await regular(path, 65536);
  if (staged.mode !== 0o444 || !staged.bytes.equals(fixture.bytes)) fail('FIRST_INSTALL_PLATFORM_BINDING_INVALID');
  return { path: platformBindingPath, original: { mode: original.mode, ...commitment(original.bytes) },
    fixture: { path: platformBindingFixture, mode: fixture.mode, ...commitment(fixture.bytes) },
    staged: { mode: 0o444, ...commitment(fixture.bytes) }, selector: 'statically-committed-first-install-refusal-only' };
}
export function checkFirstInstallOfflineIdentity() {
  if (process.platform !== 'linux' || process.arch !== 'x64' || process.getuid() === 0 ||
      process.getuid() !== process.geteuid() || process.getgid() !== process.getegid() ||
      Number(process.versions.node.split('.')[0]) < 26) fail('FIRST_INSTALL_NONROOT_LINUX_REQUIRED');
  if (process.versions.node !== FIRST_INSTALL_FIXED.nodeVersion || process.execArgv.length ||
      ['NODE_OPTIONS', 'NODE_PATH'].some((name) => process.env[name]) ||
      Object.keys(process.env).some((name) => name.startsWith('LD_') && process.env[name])) {
    fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['fixed-node-options-and-environment']);
  }
}
async function directory(path, privateOnly = false) {
  if (typeof path !== 'string' || !isAbsolute(path) || resolve(path) !== path || await realpath(path) !== path) fail('FIRST_INSTALL_PATH_INVALID');
  const st = await lstat(path, { bigint: true });
  if (!st.isDirectory() || st.uid !== BigInt(process.getuid()) || (st.mode & 0o022n) !== 0n ||
      (privateOnly && (st.mode & 0o777n) !== 0o700n)) fail('FIRST_INSTALL_DIRECTORY_INVALID');
  return st;
}
async function absent(path) {
  try { await lstat(path); } catch (error) { if (error?.code === 'ENOENT') return; throw error; }
  fail('FIRST_INSTALL_OUTPUT_EXISTS');
}
async function regular(path, maximum = 128 * 1024 * 1024) {
  const named = await lstat(path, { bigint: true });
  if (!named.isFile() || named.nlink !== 1n || named.size > BigInt(maximum)) fail('FIRST_INSTALL_FILE_INVALID');
  let handle;
  try {
    handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const before = await handle.stat({ bigint: true });
    if (!same(named, before)) fail('FIRST_INSTALL_INPUT_CHANGED');
    const bytes = Buffer.alloc(Number(before.size) + 1);
    let offset = 0;
    while (offset < bytes.length) {
      const read = await handle.read(bytes, offset, Math.min(65536, bytes.length - offset), offset);
      if (!read.bytesRead) break;
      offset += read.bytesRead;
    }
    if (BigInt(offset) !== before.size || !same(before, await handle.stat({ bigint: true })) ||
        !same(before, await lstat(path, { bigint: true }))) fail('FIRST_INSTALL_INPUT_CHANGED');
    return { bytes: bytes.subarray(0, offset), mode: Number(before.mode & 0o7777n) };
  } finally { if (handle) await handle.close(); }
}
async function* chunks(path) {
  const named = await lstat(path, { bigint: true });
  if (!named.isFile() || named.nlink !== 1n || named.size > 1073741824n) fail('FIRST_INSTALL_FILE_INVALID');
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = await handle.stat({ bigint: true });
    if (!same(named, before)) fail('FIRST_INSTALL_INPUT_CHANGED');
    let at = 0;
    while (true) {
      const buffer = Buffer.alloc(65536);
      const result = await handle.read(buffer, 0, buffer.length, at);
      if (!result.bytesRead) break;
      at += result.bytesRead;
      yield buffer.subarray(0, result.bytesRead);
    }
    if (BigInt(at) !== before.size || !same(before, await handle.stat({ bigint: true })) ||
        !same(before, await lstat(path, { bigint: true }))) fail('FIRST_INSTALL_INPUT_CHANGED');
  } finally { await handle.close(); }
}
async function writeNew(path, bytes, mode = 0o444) {
  await makeDirectory(dirname(path));
  const handle = await open(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try { await handle.writeFile(bytes); await handle.chmod(mode); await handle.sync(); }
  finally { await handle.close(); }
}
async function makeDirectory(path, mode = 0o755) {
  const created = await mkdir(path, { recursive: true, mode });
  if (created) {
    let current = created;
    await chmod(current, mode);
    for (const part of relative(created, path).split('/').filter(Boolean)) {
      current = join(current, part);
      await chmod(current, mode);
    }
  }
}
async function finishCopiedDirectory(path, mode) {
  if (!Number.isInteger(mode) || mode < 0 || mode > 0o777 || (mode & 0o022)) fail('FIRST_INSTALL_TREE_INVALID');
  const named = await directory(path, true);
  const handle = await open(path, constants.O_DIRECTORY | constants.O_NOFOLLOW | constants.O_RDONLY);
  try {
    if (!same(named, await handle.stat({ bigint: true }))) fail('FIRST_INSTALL_INPUT_CHANGED');
    await handle.chmod(mode);
  } finally { await handle.close(); }
}
async function copyStream(source, target) {
  await makeDirectory(dirname(target));
  const handle = await open(target, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try { for await (const bytes of chunks(source)) await handle.writeFile(bytes); await handle.chmod(0o444); await handle.sync(); }
  finally { await handle.close(); }
}
async function finishCopiedDirectories(root, records) {
  // Inventory is path-sorted: finalize children before their parents.
  for (let index = records.length - 1; index >= 0; index--) {
    const item = records[index];
    if (item.kind === 'directory') await finishCopiedDirectory(join(root, item.path), item.mode);
  }
}
export async function inventoryFirstInstallTree(root, aliases = [], copyTo) {
  const records = await measureTree(root, aliases, copyTo);
  if (copyTo) await finishCopiedDirectories(copyTo, records);
  return records;
}
async function measureTree(root, aliases, copyTo) {
  await directory(root);
  const allowed = new Map(aliases.map((item) => [pathName(item.path), item.target]));
  if (allowed.size !== aliases.length) fail('FIRST_INSTALL_PATH_INVALID');
  const records = [];
  let bytes = 0;
  async function walk(path = '') {
    const entries = await readdir(join(root, path), { withFileTypes: true });
    entries.sort((a, b) => utf8Compare(a.name, b.name));
    for (const entry of entries) {
      const name = path ? `${path}/${entry.name}` : entry.name;
      pathName(name);
      if (['.git', '.env', '.gjc', 'credentials'].includes(entry.name)) fail('FIRST_INSTALL_FORBIDDEN_INPUT');
      const st = await lstat(join(root, name), { bigint: true });
      const mode = Number(st.mode & 0o7777n);
      if (st.uid !== BigInt(process.getuid()) || (!st.isSymbolicLink() && (mode & 0o7022) !== 0) || records.length >= 100000) fail('FIRST_INSTALL_TREE_INVALID');
      if (st.isDirectory()) {
        records.push({ path: name, kind: 'directory', mode, byteLength: 0, sha256: null, target: null });
        if (copyTo) await mkdir(join(copyTo, name), { mode: 0o700 });
        await walk(name);
      } else if (st.isFile()) {
        const file = await regular(join(root, name));
        bytes += file.bytes.length;
        if (bytes > 2147483648) fail('FIRST_INSTALL_TREE_INVALID');
        records.push({ path: name, kind: 'file', mode, ...commitment(file.bytes), target: null });
        if (copyTo) await writeNew(join(copyTo, name), file.bytes, mode);
      } else if (st.isSymbolicLink()) {
        const target = await readlink(join(root, name));
        if (allowed.get(name) !== target || target.startsWith('/') || /[\\:\x00-\x20]/.test(target) ||
            posix.normalize(posix.join(posix.dirname(name), target)).startsWith('../')) fail('FIRST_INSTALL_LINK_INVALID');
        records.push({ path: name, kind: 'symlink', mode, byteLength: Buffer.byteLength(target), sha256: hash(Buffer.from(target)), target });
        if (copyTo) await symlink(target, join(copyTo, name));
        allowed.delete(name);
      } else fail('FIRST_INSTALL_SPECIAL_FILE');
      if (!same(st, await lstat(join(root, name), { bigint: true }))) fail('FIRST_INSTALL_INPUT_CHANGED');
    }
  }
  await walk();
  if (allowed.size) fail('FIRST_INSTALL_LINK_INVALID');
  for (const alias of aliases) {
    const destination = await realpath(join(root, alias.path));
    if (!destination.startsWith(`${root}/`)) fail('FIRST_INSTALL_LINK_INVALID');
  }
  return records.sort((a, b) => utf8Compare(a.path, b.path));
}

// Narrow ELF64 little-endian x64 inspection; never invokes an ELF, ldd, shell or
// tool selected by the candidate. Unsupported loader forms fail, not fallback.
export function inspectFirstInstallElf(bytes) {
  const incomplete = () => fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['unsupported-elf-loader']);
  if (bytes.length < 64 || bytes.readUInt32LE(0) !== 0x464c457f || bytes[4] !== 2 || bytes[5] !== 1 ||
      bytes[6] !== 1 || bytes.readUInt32LE(20) !== 1 || bytes.readUInt16LE(52) !== 64 ||
      bytes.readUInt16LE(18) !== 62 || ![2, 3].includes(bytes.readUInt16LE(16))) incomplete();
  const number = (at) => { const value = bytes.readBigUInt64LE(at); if (value > BigInt(bytes.length)) incomplete(); return Number(value); };
  const phoff = number(32), stride = bytes.readUInt16LE(54), count = bytes.readUInt16LE(56);
  if (stride !== 56 || count < 1 || count > 256 || phoff + stride * count > bytes.length) incomplete();
  const segments = [];
  for (let index = 0; index < count; index += 1) {
    const at = phoff + stride * index;
    const offset = number(at + 8), size = number(at + 32);
    if (offset + size > bytes.length) incomplete();
    segments.push({ type: bytes.readUInt32LE(at), offset, size, address: bytes.readBigUInt64LE(at + 16) });
  }
  if (!segments.some((segment) => segment.type === 1 && segment.size > 0)) incomplete();
  const text = (offset, maximum) => {
    const end = bytes.indexOf(0, offset);
    if (end < offset || end >= offset + maximum || end >= bytes.length) incomplete();
    const value = bytes.toString('utf8', offset, end);
    if (!value || /[^\x21-\x7e]/.test(value)) incomplete();
    return value;
  };
  const interpreters = segments.filter((segment) => segment.type === 3);
  if (interpreters.length > 1) incomplete();
  const interpreter = interpreters.length ? text(interpreters[0].offset, interpreters[0].size) : null;
  const dynamic = segments.filter((segment) => segment.type === 2);
  if (dynamic.length > 1) incomplete();
  const entries = [];
  if (dynamic.length) {
    const segment = dynamic[0];
    let terminated = false;
    for (let at = segment.offset; at + 16 <= segment.offset + segment.size; at += 16) {
      const tag = bytes.readBigUInt64LE(at), value = bytes.readBigUInt64LE(at + 8);
      if (tag === 0n) { terminated = true; break; }
      if ([0x6ffffefbn, 0x6ffffefcn, 0x7ffffffdn, 0x7fffffffn].includes(tag)) incomplete(); // audit/filter/auxiliary
      entries.push({ tag, value });
    }
    if (!terminated) incomplete();
  }
  const strings = entries.find((entry) => entry.tag === 5n);
  const stringSize = entries.find((entry) => entry.tag === 10n);
  let table = null;
  if (strings && stringSize) {
    const load = segments.find((segment) => segment.type === 1 && strings.value >= segment.address &&
      strings.value - segment.address < BigInt(segment.size));
    if (!load || stringSize.value > BigInt(bytes.length)) incomplete();
    table = load.offset + Number(strings.value - load.address);
    if (table + Number(stringSize.value) > bytes.length) incomplete();
  }
  const names = (tag) => entries.filter((entry) => entry.tag === tag).map((entry) => {
    if (table === null || entry.value >= stringSize.value) incomplete();
    return text(table + Number(entry.value), Number(stringSize.value - entry.value));
  });
  const runpath = names(29n);
  // Lexical collapse across a symlink need not agree with the loader.
  // Accept leading parent hops from the measured physical origin only.
  for (const route of runpath.flatMap((text) => text.split(':'))) {
    if (route.startsWith('$ORIGIN/') && !/^\$ORIGIN\/(?:\.\.\/)*(?:[A-Za-z0-9_+-][A-Za-z0-9_.+-]*\/)*[A-Za-z0-9_+-][A-Za-z0-9_.+-]*$/.test(route)) incomplete();
  }
  return { interpreter, needed: names(1n), rpath: names(15n), runpath };
}

// This is one reviewed same-open-object callback, not generic fd dataflow.
// Full copied-source equality and fixed function hashes are necessary but not
// sufficient: verify the specific AST receiver/verification order/closure too.
export function inspectFirstInstallControllerFdSource(source, reviewedSource) {
  let reason = 'verified-controller-source-fd';
  const invalid = () => fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['verified-controller-source-fd'], [{
    root: 'controller', path: controllerFdSource, reason,
  }]);
  try {
    if (typeof source !== 'string' || typeof reviewedSource !== 'string' || source !== reviewedSource ||
        Buffer.byteLength(source) > 1024 * 1024) invalid();
    reason = 'verified-controller-source-fd-structure';
    const program = loadEcmaParser()(source, { sourceType: 'module', createImportExpressions: true }).program;
    const children = (node) => Object.entries(node).filter(([key]) => !['loc', 'extra', 'comments', 'leadingComments', 'trailingComments', 'innerComments'].includes(key))
      .flatMap(([, value]) => Array.isArray(value) ? value.filter((item) => item?.type) : value?.type ? [value] : []);
    const nodes = [], pending = [program];
    while (pending.length) { const node = pending.pop(); nodes.push(node); pending.push(...children(node)); }
    const named = (node, name) => node?.type === 'Identifier' && node.name === name;
    const text = (node) => source.slice(node.start, node.end);
    const member = (node, object, property) => node?.type === 'MemberExpression' && !node.computed && named(node.object, object) && named(node.property, property);
    const functions = {};
    for (const name of ['loadController', 'protectedFile', 'matchesBytes']) {
      const matches = program.body.filter((node) => node.type === 'FunctionDeclaration' && named(node.id, name));
      if (matches.length !== 1 || matches[0].async || matches[0].generator) invalid();
      functions[name] = matches[0];
    }
    const verifyImports = program.body.filter((node) => node.type === 'ImportDeclaration' && node.source.value === './service-controller-native-provenance.js');
    if (verifyImports.length !== 1 || verifyImports[0].specifiers.length !== 2) invalid();
    for (const name of ['verifyControllerNativeBuildManifest', 'assertControllerNativeExports']) {
      if (!verifyImports[0].specifiers.some((item) => item.type === 'ImportSpecifier' &&
          named(item.imported, name) && named(item.local, name)) ||
          nodes.filter((node) => named(node, name) && node.start > verifyImports[0].end).length !== 1) invalid();
    }
    const returned = functions.loadController.body.body.at(-1);
    const call = returned?.type === 'ReturnStatement' ? returned.argument : null;
    if (call?.type !== 'CallExpression' || !named(call.callee, 'protectedFile') || call.arguments.length !== 4 ||
        !member(call.arguments[0], 'LINUX_FIRST_INSTALL_ADAPTER_PATHS', 'addon') ||
        call.arguments[1].type !== 'BigIntLiteral' || call.arguments[1].value !== '0o555' ||
        text(call.arguments[2]) !== 'fixture.controller.addon.byteLength') invalid();
    const callback = call.arguments[3];
    if (callback?.type !== 'ArrowFunctionExpression' || callback.async || callback.params.length !== 2 ||
        !named(callback.params[0], 'addonBytes') || !named(callback.params[1], 'fd') || callback.body.type !== 'BlockStatement') invalid();
    const statements = callback.body.body;
    if (statements.length !== 10 ||
        text(statements[0]) !== 'matchesBytes(addonBytes, fixture.controller.addon);' ||
        text(statements[1]) !== 'const checked = verifyControllerNativeBuildManifest({ ...metadata, addonBytes });' ||
        statements[2].type !== 'IfStatement' || statements[2].alternate ||
        text(statements[2].consequent) !== "deny('SERVICE_ACCESS_DENIED');" ||
        text(statements[3]) !== 'const module = { exports: {} };') invalid();
    const checks = ['sourceTreeSha256', 'signingKeyFingerprint', 'addon.sha256', 'policy.sha256', 'manifest.sha256'];
    if (text(statements[2].test).replace(/\s+/g, ' ') !== checks.map((field) =>
      `checked.${field.replace('.sha256', 'Sha256')} !== fixture.controller.${field}`).join(' || ')) invalid();
    const callbackNodes = nodes.filter((node) => node.start >= callback.start && node.end <= callback.end);
    const loads = nodes.filter((node) => node.type === 'CallExpression' && member(node.callee, 'process', 'dlopen'));
    if (loads.length !== 1 || nodes.filter((node) => named(node, 'dlopen')).length !== 1) invalid();
    const load = loads[0], image = load.arguments[1];
    const loadIndex = statements.findIndex((node) => node.type === 'ExpressionStatement' && node.expression === load);
    if (loadIndex !== 4 || !named(load.arguments[0], 'module') || load.arguments.length !== 2 ||
        image?.type !== 'TemplateLiteral' || image.expressions.length !== 1 || !named(image.expressions[0], 'fd') ||
        image.quasis[0].value.cooked !== '/proc/self/fd/' || image.quasis[1].value.cooked !== '' ||
        callbackNodes.filter((node) => named(node, 'fd')).length !== 2 ||
        callbackNodes.some((node) => ['AssignmentExpression', 'UpdateExpression'].includes(node.type) && named(node.left ?? node.argument, 'fd'))) invalid();
    if (text(statements[5]) !== 'const addon = module.exports;' ||
        text(statements[6]) !== 'assertControllerNativeExports(addon);' ||
        text(statements[8]) !== 'const native = createServiceNativeFactory(() => addon)({ roles: fixture.binding.roles });' ||
        text(statements[9]) !== 'return Object.freeze({ native, installSession });') invalid();
    const capture = statements[7].declarations[0];
    const methods = ['begin', 'consume', 'seal', 'publish', 'close'];
    if (statements[7].kind !== 'const' || statements[7].declarations.length !== 1 || !named(capture.id, 'installSession') ||
        !member(capture.init.callee, 'Object', 'freeze') || capture.init.arguments.length !== 1 ||
        capture.init.arguments[0].properties.length !== methods.length || methods.some((method, index) =>
          text(capture.init.arguments[0].properties[index]) !== `${method}: addon.${method}_install_v3`)) invalid();
    const helper = functions.protectedFile;
    const descriptor = helper.body.body.find((node) => node.type === 'VariableDeclaration' && node.kind === 'const' &&
      node.declarations.some((item) => named(item.id, 'fd') && item.init?.type === 'CallExpression' && named(item.init.callee, 'openSync') && named(item.init.arguments[0], 'path')));
    const helperNodes = nodes.filter((node) => node.start >= helper.start && node.end <= helper.end);
    const reads = helperNodes.filter((node) => node.type === 'CallExpression' && named(node.callee, 'readSync'));
    const stats = helperNodes.filter((node) => node.type === 'CallExpression' && named(node.callee, 'fstatSync'));
    const action = helperNodes.filter((node) => node.type === 'CallExpression' && named(node.callee, 'action'));
    const closing = nodes.filter((node) => node.type === 'CallExpression' && named(node.callee, 'closeSync'));
    const owner = helper.body.body[2];
    if (!descriptor || text(descriptor) !== 'const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);' ||
        nodes.filter((node) => node.type === 'CallExpression' && named(node.callee, 'openSync')).length !== 1 ||
        helper.body.body.length !== 3 || owner.type !== 'TryStatement' || owner.handler ||
        helperNodes.filter((node) => named(node, 'fd')).length !== 8 ||
        stats.length !== 3 || stats.some((node) => !named(node.arguments[0], 'fd')) ||
        reads.length !== 2 || !reads.some((node) => text(node) === 'readSync(fd, bytes, at, bytes.length - at, at)') ||
        !reads.some((node) => text(node) === 'readSync(fd, Buffer.alloc(1), 0, 1, bytes.length)') ||
        action.length !== 1 || text(action[0]) !== 'action(bytes, fd)' || reads.some((node) => node.end > action[0].start) ||
        action[0].start < owner.block.start || action[0].end > owner.block.end ||
        closing.length !== 1 || text(owner.finalizer.body[0]) !== "try { closeSync(fd); } catch { deny('SERVICE_IO_FAILED', true); }" ||
        owner.finalizer.body.length !== 1) invalid();
    if (functions.matchesBytes.body.body.length !== 1 || text(functions.matchesBytes.body.body[0]) !==
        "if (bytes.length !== expectedCommitment.byteLength || digest(bytes) !== expectedCommitment.sha256) deny('SERVICE_STALE');") invalid();
    const paths = program.body.find((node) => node.type === 'ExportNamedDeclaration' && node.declaration?.type === 'VariableDeclaration' &&
      node.declaration.declarations.some((item) => named(item.id, 'LINUX_FIRST_INSTALL_ADAPTER_PATHS')))?.declaration.declarations[0].init;
    const addon = paths?.arguments?.[0]?.properties?.find((node) => named(node.key, 'addon'))?.value;
    if (!member(paths?.callee, 'Object', 'freeze') || addon?.type !== 'TemplateLiteral' || addon.expressions.length !== 1 ||
        !named(addon.expressions[0], 'CONTROLLER_ROOT') || addon.quasis[0].value.cooked !== '' || addon.quasis[1].value.cooked !== `/${controllerFdTarget}`) invalid();
    // No structural match can authorize unpinned source, even when compared to itself.
    reason = 'verified-controller-source-fd-pins';
    if (hash(Buffer.from(source)) !== controllerFdInvariant.sourceSha256 ||
        Object.entries(functions).some(([name, node]) => hash(Buffer.from(text(node))) !== controllerFdInvariant[name])) invalid();
    return Object.freeze({ kind: 'verified-controller-source-fd', sourceSha256: controllerFdInvariant.sourceSha256,
      functionSha256: controllerFdInvariant.loadController, protectedFileSha256: controllerFdInvariant.protectedFile,
      matchesBytesSha256: controllerFdInvariant.matchesBytes, offset: load.callee.property.start,
      callbackOffset: callback.start, verifierOffset: statements[1].declarations[0].init.start,
      route: controllerFdRoute, target: controllerFdTarget, policy: controllerPolicy,
      manifest: controllerManifest, signature: `${controllerManifest}.sig`, package: 'native-control/package.json',
      inheritedDescriptor: false, runtimeSameObjectProof: false });
  } catch (error) {
    if (error?.code === 'FIRST_INSTALL_PARSER_UNAVAILABLE') throw error;
    invalid();
  }
}

// Read-only candidate integrity for this single retained-source descriptor
// route. Native loading is never performed by this offline verifier.
export async function verifyFirstInstallControllerFdRoute({ controllerRoot, site, commitments }) {
  if (!noOverlap(controllerRoot, sourceRoot)) fail('FIRST_INSTALL_ORIGINAL_REFERENCE_REQUIRED');
  await directory(controllerRoot);
  const sourcePath = join(controllerRoot, controllerFdSource);
  const reviewedPath = join(sourceRoot, controllerFdSource);
  if (await realpath(sourcePath) !== sourcePath || await realpath(reviewedPath) !== reviewedPath) {
    fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['verified-controller-source-fd']);
  }
  const reviewed = await regular(reviewedPath, 1024 * 1024);
  const copied = await regular(sourcePath, 1024 * 1024);
  if (copied.mode !== reviewed.mode || ![0o444, 0o644].includes(reviewed.mode) || !copied.bytes.equals(reviewed.bytes)) {
    fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['verified-controller-source-fd']);
  }
  const profile = inspectFirstInstallControllerFdSource(copied.bytes.toString('utf8'), reviewed.bytes.toString('utf8'));
  exact(site, ['loader', 'offset', 'specifier', 'verifiedSourceFd'], 'FIRST_INSTALL_CLOSURE_INCOMPLETE');
  exact(site.verifiedSourceFd, Object.keys(profile), 'FIRST_INSTALL_CLOSURE_INCOMPLETE');
  if (site?.loader !== 'dlopen' || site.offset !== profile.offset || site.specifier !== controllerFdRoute ||
      hashJson(site.verifiedSourceFd) !== hashJson(profile)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['verified-controller-source-fd']);
  exact(commitments, ['addon', 'manifest', 'signature', 'policy', 'package']);
  const values = {};
  for (const [name, path] of Object.entries({ addon: controllerFdTarget, manifest: controllerManifest,
    signature: `${controllerManifest}.sig`, policy: controllerPolicy, package: 'native-control/package.json' })) {
    exact(commitments[name], ['byteLength', 'sha256']);
    const absolute = join(controllerRoot, path);
    if (await realpath(absolute) !== absolute) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['verified-controller-source-fd']);
    const file = await regular(absolute, name === 'addon' ? 16 * 1024 * 1024 : 1024 * 1024);
    if (file.mode !== (name === 'addon' ? 0o555 : 0o444)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['verified-controller-source-fd']);
    values[name] = file.bytes;
    if (hashJson(commitment(values[name])) !== hashJson(commitments[name])) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['verified-controller-source-fd-bytes']);
  }
  const verified = verifyControllerNativeBuildManifest({ manifestBytes: values.manifest, policyBytes: values.policy,
    signatureBytes: values.signature, packageBytes: values.package, addonBytes: values.addon });
  return { kind: 'verified-controller-source-fd', from: controllerFdSource, sourceSha256: profile.sourceSha256,
    offset: profile.offset, callbackOffset: profile.callbackOffset, verifierOffset: profile.verifierOffset,
    functionSha256: profile.functionSha256, protectedFileSha256: profile.protectedFileSha256,
    matchesBytesSha256: profile.matchesBytesSha256, route: controllerFdRoute,
    target: { path: controllerFdTarget, ...commitment(values.addon) },
    policy: { path: controllerPolicy, ...commitment(values.policy) },
    controllerManifestSha256: verified.manifestSha256, controllerSourceTreeSha256: verified.sourceTreeSha256,
    signingKeyFingerprint: verified.signingKeyFingerprint, inheritedDescriptor: false,
    runtimeSameObjectProof: false, executionApproval: false };
}

// Pinned Babel parses ECMAScript syntax; the bounded lexical binding walk below
// inventories known Node loading APIs. It is not a reachability theorem or an
// alternative to independent first-exec enforcement. Unknown loads stay open.
export function inspectFirstInstallJavascript(source, sourcePath = null, vendorVersion = null) {
  const parse = loadEcmaParser();
  const unresolved = (reason, node) => fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', [reason], sourcePath ? [{
    root: 'controller', path: sourcePath, reason, ...(Number.isSafeInteger(node?.start) ? { offset: node.start } : {}),
  }] : []);
  if (typeof source !== 'string' || Buffer.byteLength(source) > 8 * 1024 * 1024) unresolved('ecmascript-source-bound');
  const retained = sourcePath === controllerFdSource ? inspectFirstInstallControllerFdSource(source,
    readFileSync(join(sourceRoot, controllerFdSource), { flag: constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) }).toString('utf8')) : null;
  let program;
  try { program = parse(source, { sourceType: 'unambiguous', createImportExpressions: true,
    allowReturnOutsideFunction: true, errorRecovery: false, attachComment: false }).program; }
  catch (error) { unresolved('ecmascript-syntax', { start: error?.pos }); }
  if (vendorVersion !== null) {
    const reviewed = inspectPinnedVendorRoutes({ path:sourcePath, packageVersion:vendorVersion,
      sourceBytes:Buffer.from(source), program, nodeVersion:process.versions.node });
    if (reviewed) return reviewed.loads;
  }
  const modules = {
    'node:child_process': ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork'],
    'node:module': ['require', 'createRequire', 'register', 'registerHooks', '_load', '_compile'],
    'node:worker_threads': ['Worker'], 'node:process': ['dlopen'],
  };
  const canonicalModule = (name) => Object.hasOwn(modules, name) ? name : Object.hasOwn(modules, `node:${name}`) ? `node:${name}` : null;
  const rootScope = { parent: null, functionScope: true, bindings: new Map() };
  const writtenGlobals = new Set();
  const scopes = new WeakMap(), parents = new WeakMap(), bindingIdentifiers = new WeakSet(), nodes = [];
  const bind = (pattern, scope, value) => {
    if (!pattern) return;
    if (pattern.type === 'Identifier') { bindingIdentifiers.add(pattern); scope.bindings.set(pattern.name, value); }
    else if (pattern.type === 'AssignmentPattern') bind(pattern.left, scope, { kind: 'unknown' });
    else if (pattern.type === 'RestElement') bind(pattern.argument, scope, { kind: 'unknown' });
    else if (pattern.type === 'ObjectPattern') for (const property of pattern.properties) {
      if (property.type === 'ObjectProperty' && !property.computed) bind(property.value, scope,
        { kind: 'projection', base: value, key: property.key.name ?? property.key.value });
      else bind(property.argument, scope, { kind: 'unknown' });
    }
    else if (pattern.type === 'ArrayPattern') for (const element of pattern.elements) bind(element, scope, { kind: 'unknown' });
  };
  const functionTypes = new Set(['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression', 'ObjectMethod', 'ClassMethod', 'ClassPrivateMethod']);
  const stack = [{ node: program, scope: rootScope, parent: null, key: null }];
  while (stack.length) {
    const frame = stack.pop(), node = frame.node;
    if (!node || typeof node.type !== 'string' || scopes.has(node)) continue;
    if (nodes.length >= 500000) unresolved('ecmascript-node-bound', node);
    let scope = frame.scope;
    if (node.type === 'FunctionDeclaration' || node.type === 'ClassDeclaration') bind(node.id, scope, { kind: 'unknown' });
    if (functionTypes.has(node.type) || node.type === 'BlockStatement' || node.type === 'CatchClause') {
      scope = { parent: scope, functionScope: functionTypes.has(node.type), bindings: new Map() };
      if (node.type === 'FunctionExpression') bind(node.id, scope, { kind: 'unknown' });
      for (const param of node.params ?? []) bind(param, scope, { kind: 'unknown' });
      if (node.type === 'CatchClause') bind(node.param, scope, { kind: 'unknown' });
    }
    scopes.set(node, scope); parents.set(node, { node: frame.parent, key: frame.key }); nodes.push(node);
    if (node.type === 'VariableDeclaration') for (const declaration of node.declarations) {
      let owner = scope;
      if (node.kind === 'var') while (owner.parent && !owner.functionScope) owner = owner.parent;
      bind(declaration.id, owner, { kind: 'variable', init: declaration.init, scope, constant: node.kind === 'const',
        declarationOffset: node.start, mutated: false });
    }
    if (node.type === 'ImportDeclaration') for (const specifier of node.specifiers) {
      const module = canonicalModule(node.source.value);
      const imported = specifier.imported?.name ?? specifier.imported?.value;
      const value = module && ['ImportNamespaceSpecifier', 'ImportDefaultSpecifier'].includes(specifier.type)
        ? { kind: 'namespace', module } : module && modules[module].includes(imported) ? { kind: 'loader', loader: imported }
          : node.source.value === 'node:url' && imported === 'fileURLToPath' ? { kind: 'url-helper' }
            : node.source.value === './service-linux-first-install-scope.js' && imported === 'CONTROLLER_ROOT'
              ? { kind: 'controller-root' } : { kind: 'unknown' };
      bind(specifier.local, scope, value);
    }
    for (const [key, value] of Object.entries(node)) {
      if (['loc', 'extra', 'comments', 'leadingComments', 'trailingComments', 'innerComments'].includes(key)) continue;
      if (Array.isArray(value)) for (let index = value.length - 1; index >= 0; index -= 1) {
        if (value[index]?.type) stack.push({ node: value[index], scope, parent: node, key });
      }
      else if (value?.type) stack.push({ node: value, scope, parent: node, key });
    }
  }
  const binding = (scope, name) => {
    for (let at = scope; at; at = at.parent) if (at.bindings.has(name)) return at.bindings.get(name);
    return null;
  };
  const propertyName = (node) => !node.computed && node.property?.type === 'Identifier' ? node.property.name
    : node.computed && node.property?.type === 'StringLiteral' ? node.property.value : null;
  const importMetaUrl = (node) => node?.type === 'MemberExpression' && !node.computed && node.property.name === 'url' &&
    node.object.type === 'MetaProperty' && node.object.meta.name === 'import' && node.object.property.name === 'meta';
  const literal = (node, seen = new Set()) => {
    if (node?.type === 'StringLiteral') return node.value;
    if (node?.type === 'TemplateLiteral' && node.expressions.length === 0) return node.quasis[0].value.cooked;
    if (node?.type === 'Identifier') {
      const entry = binding(scopes.get(node), node.name);
      if (entry?.kind === 'variable' && entry.constant && !entry.mutated && !seen.has(entry)) {
        seen.add(entry); return literal(entry.init, seen);
      }
    }
    return null;
  };
  const valueOfBinding = (entry, seen) => {
    if (!entry || seen.has(entry)) return { kind: 'unknown' };
    const next = new Set(seen); next.add(entry);
    if (entry.kind === 'variable') {
      const value = resolveValue(entry.init, next);
      return entry.mutated && ['loader', 'namespace', 'url-helper', 'controller-root'].includes(value.kind) ? { kind: 'unsafe', reason: 'mutated-loader-binding' } : value;
    }
    if (entry.kind === 'projection') {
      const base = valueOfBinding(entry.base, next);
      return base.kind === 'namespace' && modules[base.module].includes(entry.key)
        ? entry.mutated ? { kind: 'unsafe', reason: 'mutated-loader-binding' } : { kind: 'loader', loader: entry.key }
        : { kind: 'unknown' };
    }
    return entry.mutated && ['loader', 'namespace', 'url-helper', 'controller-root'].includes(entry.kind) ? { kind: 'unsafe', reason: 'mutated-loader-binding' } : entry;
  };
  const resolveValue = (node, seen = new Set()) => {
    if (!node) return { kind: 'unknown' };
    if (node.type === 'Identifier') {
      const entry = binding(scopes.get(node), node.name);
      if (entry) return valueOfBinding(entry, seen);
      if (writtenGlobals.has(node.name) && ['process', 'module', 'require', 'URL', 'eval', 'Function'].includes(node.name)) return { kind: 'unsafe', reason: 'mutated-loader-binding' };
      if (node.name === 'process' || node.name === 'module') return { kind: 'namespace', module: `node:${node.name}` };
      if (node.name === 'require') return { kind: 'loader', loader: 'require' };
      if (node.name === 'eval' || node.name === 'Function') return { kind: 'unsafe', reason: 'evaluated-code' };
      return { kind: 'unknown' };
    }
    if (node.type === 'MemberExpression' || node.type === 'OptionalMemberExpression') {
      const base = resolveValue(node.object, seen), name = propertyName(node);
      if (base.kind === 'unsafe') return base;
      if (base.kind === 'loader') return { kind: 'unsafe', reason: 'indirect-loader' };
      if (base.kind === 'namespace') return name === null ? { kind: 'unsafe', reason: 'computed-loader' }
        : modules[base.module].includes(name) ? { kind: 'loader', loader: name } : { kind: 'unknown' };
    }
    if (node.type === 'CallExpression' || node.type === 'OptionalCallExpression') {
      const callee = resolveValue(node.callee, seen);
      if (callee.kind === 'loader' && callee.loader === 'createRequire') return node.arguments.length === 1 && importMetaUrl(node.arguments[0])
        ? { kind: 'loader', loader: 'require' } : { kind: 'unsafe', reason: 'require-factory-base' };
      if (callee.kind === 'loader' && callee.loader === 'require') {
        const module = canonicalModule(literal(node.arguments[0]));
        if (module) return { kind: 'namespace', module };
      }
    }
    return { kind: 'unknown' };
  };
  for (const node of nodes) if (node.type === 'AssignmentExpression' || node.type === 'UpdateExpression') {
    const left = node.left ?? node.argument;
    if (left.type === 'Identifier') {
      const entry = binding(scopes.get(left), left.name);
      if (entry) entry.mutated = true;
      else writtenGlobals.add(left.name);
    }
    else if (['loader', 'unsafe'].includes(resolveValue(left).kind)) unresolved('mutated-loader-binding', left);
  }
  const staticModuleUrl = (node) => node?.type === 'NewExpression' && node.callee.type === 'Identifier' && node.callee.name === 'URL' &&
    !writtenGlobals.has('URL') && binding(scopes.get(node.callee), 'URL') === null && node.arguments.length === 2 && importMetaUrl(node.arguments[1]) ? literal(node.arguments[0]) : null;
  const controllerPath = (node, seen = new Set()) => {
    if (node?.type === 'Identifier') {
      const entry = binding(scopes.get(node), node.name);
      if (entry?.kind === 'variable' && entry.constant && !entry.mutated && !seen.has(entry)) {
        seen.add(entry); return controllerPath(entry.init, seen);
      }
    }
    if (node?.type === 'TemplateLiteral' && node.expressions.length === 1 && node.quasis[0].value.cooked === '' &&
        resolveValue(node.expressions[0]).kind === 'controller-root') return node.quasis[1].value.cooked;
    return null;
  };
  const subprocessProfile = (node, executable, loader) => {
    if (managerCommands.has(executable) &&
        loader === 'spawnSync' && sourcePath === 'native-control/src/service-linux-install-command.js') {
      const ret = parents.get(node)?.node;
      const branch = parents.get(ret)?.node;
      const block = parents.get(branch)?.node;
      const fn = parents.get(block)?.node;
      const name = managerCommands.get(executable);
      if (fn?.type !== 'FunctionDeclaration' || fn.id?.name !== 'spawnFixedInstallCommand' ||
          fn.params.map(p => p.name).join(',') !== 'program,argv,options' || block?.type !== 'BlockStatement' ||
          ret?.type !== 'ReturnStatement' || branch?.type !== 'IfStatement' || branch.consequent !== ret ||
          branch.test?.operator !== '===' || branch.test.left?.name !== 'program' || branch.test.right?.name !== name ||
          literal(branch.test.right) !== executable || node.type !== 'CallExpression' ||
          node.callee.type !== 'Identifier' || node.callee.name !== 'spawnSync' ||
          node.arguments[0]?.type !== 'StringLiteral' || node.arguments.length !== 3 ||
          node.arguments[1]?.type !== 'Identifier' || node.arguments[1].name !== 'argv' ||
          node.arguments[2]?.type !== 'Identifier' || node.arguments[2].name !== 'options') {
        return {kind:'unsupported-fixed-subprocess-arguments'};
      }
      // This inventory proves the executable selected by this site, not the
      // whole command policy. Fixed argument/timeout/effect validation stays
      // inside the separately measured and reviewed first-install runner.
      return { kind:'fixed-first-install-manager-executable', codeInputs:[] };
    }
    if ((!systemCommands.has(executable) && executable !== stateCommand) || !['spawnSync', 'execFileSync'].includes(loader)) return null;
    const argv = node.arguments[1], options = node.arguments[2];
    const invalid = { kind: 'unsupported-fixed-subprocess-arguments' };
    if (argv?.type !== 'ArrayExpression' || options?.type !== 'ObjectExpression' ||
        options.properties.some((property) => property.type !== 'ObjectProperty' || property.computed ||
          ((property.key.name ?? property.key.value) === 'shell' && property.value.value !== false))) return invalid;
    const args = argv.elements;
    if (executable === '/usr/bin/getent' && sourcePath === 'native-control/src/service-compatibility.js' && loader === 'execFileSync' &&
        args.length === 2 && literal(args[0]) === 'passwd' && args[1]?.type === 'CallExpression' &&
        propertyName(args[1].callee) === 'slice' && args[1].arguments.length === 1 && args[1].arguments[0].value === 4 &&
        args[1].callee.object?.type === 'MemberExpression' && propertyName(args[1].callee.object) === 'value' &&
        propertyName(args[1].callee.object.object) === 'daemon' && args[1].callee.object.object.object?.name === 'roles') {
      return { kind: 'fixed-daemon-account-lookup', argvPrefix: ['passwd'], selector: 'roles-daemon-uid', codeInputs: [] };
    }
    if (executable === stateCommand && sourcePath === stateExecutor && loader === 'spawnSync' &&
        args.length === 0 && hash(Buffer.from(source)) === stateExecutorSha256) {
      return { kind: 'fixed-controller-host-state', executorSha256: stateExecutorSha256, codeInputs: [] };
    }
    const credential = (node, name, prefix) => node?.type === 'TemplateLiteral' && node.expressions.length === 1 &&
      node.expressions[0].type === 'Identifier' && node.expressions[0].name === name && node.quasis[0].value.cooked === prefix && node.quasis[1].value.cooked === '';
    if (executable === '/usr/bin/setpriv' && sourcePath === 'native-control/src/service-linux-install-observation.js' && loader === 'spawnSync' &&
        args.length === 10 && credential(args[0], 'uid', '--reuid=') && credential(args[1], 'gid', '--regid=') &&
        hashJson(args.slice(2, 8).map((argument) => literal(argument))) === hashJson(['--clear-groups', '--no-new-privs', '--bounding-set=-all', '--inh-caps=-all', '--ambient-caps=-all', '--']) &&
        controllerPath(args[8]) === '/runtime/bin/node' && controllerPath(args[9]) === '/native-control/scripts/observe-linux-first-install-process.mjs') {
      return { kind: 'fixed-setpriv-node-observer', credentialSelectors: ['uid', 'gid'],
        codeInputs: ['runtime/bin/node', 'native-control/scripts/observe-linux-first-install-process.mjs'].map((path) => ({
          root: 'controller', path, language: path.endsWith('.mjs') ? 'javascript' : 'elf', specifier: `${FIRST_INSTALL_FIXED.generationPath}/controller/${path}`,
        })) };
    }
    return invalid;
  };
  const sites = [];
  for (const node of nodes) {
    if (node.type === 'ImportDeclaration' || node.type === 'ExportAllDeclaration' || (node.type === 'ExportNamedDeclaration' && node.source)) {
      sites.push({ offset: node.start, loader: 'import', specifier: node.source.value }); continue;
    }
    if (node.type === 'ImportExpression') { sites.push({ offset: node.start, loader: 'import', specifier: literal(node.source) }); continue; }
    if (node.type === 'CallExpression' || node.type === 'OptionalCallExpression' || node.type === 'NewExpression') {
      const callee = resolveValue(node.callee);
      if (callee.kind === 'unsafe') unresolved(callee.reason, node.callee);
      if (callee.kind !== 'loader') continue;
      if (['register', 'registerHooks', '_load', '_compile'].includes(callee.loader)) unresolved('evaluated-code', node.callee);
      if (callee.loader === 'createRequire') {
        if (resolveValue(node).kind === 'unsafe') unresolved('require-factory-base', node);
        continue;
      }
      const argument = node.arguments[callee.loader === 'dlopen' ? 1 : 0];
      const site = { offset: node.callee.property?.start ?? node.callee.start, loader: callee.loader,
        specifier: callee.loader === 'Worker' ? staticModuleUrl(argument) ?? literal(argument) : literal(argument) };
      const profile = subprocessProfile(node, site.specifier, callee.loader);
      if (profile) site.argumentsProfile = profile;
      if (retained && callee.loader === 'dlopen') {
        if (retained.offset !== site.offset) unresolved('verified-controller-source-fd', node);
        site.specifier = controllerFdRoute;
        site.verifiedSourceFd = retained;
      }
      if (sourcePath === 'native-control/src/service-linux-status-bootstrap.js' && callee.loader === 'dlopen' && argument?.type === 'Identifier') {
        const entry = binding(scopes.get(argument), argument.name), init = entry?.init;
        if (entry?.kind === 'variable' && entry.constant && !entry.mutated && init?.type === 'CallExpression' && init.arguments.length === 1 &&
            resolveValue(init.callee).kind === 'url-helper' && staticModuleUrl(init.arguments[0]) === '../build/Release/service-status-bridge.node' &&
            node.arguments.length === 2 && node.arguments[0].type === 'Identifier' && node.arguments[0].name === 'module') {
          site.specifier = '../build/Release/service-status-bridge.node'; site.definitionOffset = entry.declarationOffset;
        }
      }
      sites.push(site);
    }
  }
  for (const node of nodes) if (node.type === 'Identifier' && !bindingIdentifiers.has(node)) {
    const { node: parent, key } = parents.get(node);
    if (!parent || parent.type.startsWith('Import') || (['ObjectProperty', 'ObjectMethod', 'MemberExpression', 'OptionalMemberExpression'].includes(parent.type) &&
      key === (parent.type.startsWith('Object') ? 'key' : 'property') && !parent.computed)) continue;
    const value = resolveValue(node);
    if (value.kind === 'unsafe') unresolved(value.reason, node);
    if (!['loader', 'namespace'].includes(value.kind)) continue;
    if ((['CallExpression', 'OptionalCallExpression', 'NewExpression'].includes(parent.type) && parent.callee === node) ||
        (['MemberExpression', 'OptionalMemberExpression'].includes(parent.type) && parent.object === node) ||
        (['CallExpression', 'OptionalCallExpression'].includes(parent.type) && parent.arguments[0] === node &&
          value.kind === 'namespace' && value.module === 'node:module' && resolveValue(parent.callee).kind === 'loader' &&
          resolveValue(parent.callee).loader === 'dlopen') ||
        (parent.type === 'VariableDeclarator' && parent.init === node) || (parent.type === 'UnaryExpression' && parent.operator === 'typeof')) continue;
    unresolved(value.kind === 'loader' ? 'indirect-loader' : 'namespace-escape', node);
  }
  for (const node of nodes) if (['MemberExpression', 'OptionalMemberExpression'].includes(node.type)) {
    const value = resolveValue(node); if (value.kind === 'unsafe') unresolved(value.reason, node);
  }
  if (retained && sites.filter((site) => site.verifiedSourceFd === retained).length !== 1) unresolved('verified-controller-source-fd');
  if (sites.some((site) => ['vm', 'node:vm', 'repl', 'node:repl', 'inspector', 'node:inspector', 'wasi', 'node:wasi'].includes(site.specifier))) unresolved('evaluated-code');
  if (sites.some((site) => site.specifier !== null && !['import', 'require'].includes(site.loader) && isBuiltin(site.specifier))) {
    unresolved('builtin-is-not-executable');
  }
  return sites.sort((a, b) => a.offset - b.offset);
}
async function inspectStagedJavascript(root, path, bytes) {
  const metadata = pinnedVendorPackagePath(path);
  let version = null;
  if (metadata !== null) {
    const { bytes: packageBytes } = await regular(join(root,metadata),65536);
    verifyPinnedVendorMetadata(path,packageBytes);
    const pkg = parseStrictJsonBytes(packageBytes);
    if (typeof pkg.version !== 'string' || pkg.name !== metadata.split('/')[1]) {
      fail('FIRST_INSTALL_CLOSURE_INCOMPLETE',['vendor-package-metadata'],[{root:'controller',path,reason:'vendor-package-metadata'}]);
    }
    version = pkg.version;
  }
  return inspectFirstInstallJavascript(new TextDecoder('utf-8',{fatal:true}).decode(bytes),path,version);
}
function maintainedSpecification(inventory) {
  const objects = new Map(inventory.objects.map((object) => [object.id, object]));
  const projected = new Map();
  if (!Array.isArray(inventory.loadPathAssertions) || inventory.loadPathAssertions.length !== inventory.loadEdges.length) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE');
  for (const [index, assertion] of inventory.loadPathAssertions.entries()) {
    if (hashJson(assertion.edge) !== hashJson(inventory.loadEdges[index])) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE');
    const sourceObject = objects.get(assertion.edge.from), targetObject = objects.get(assertion.edge.to);
    // Validate even the routes not emitted to the status-only wrapper.
    exact(assertion, ['edge', 'entry', 'aliases']);
    exact(assertion.entry, ['mode', 'root', 'path']);
    const { mechanism } = assertion.edge;
    const mode = assertion.entry.mode;
    if (assertion.entry.root !== targetObject.root || !Array.isArray(assertion.aliases) || assertion.aliases.length ||
        (mode !== 'package-exact-file' && assertion.entry.path !== targetObject.path)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE');
    if (['import', 'require'].includes(mechanism)) {
      if (!['package-exact-file', 'module-relative'].includes(mode)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE');
      if (mode === 'module-relative' && (!/^\.\.?\//.test(assertion.edge.specifier) ||
          posix.join(posix.dirname(sourceObject.path), assertion.edge.specifier) !== targetObject.path)) {
        fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['module-relative']);
      }
    } else {
      const { specifier } = assertion.edge;
      const expected = targetObject.root === 'system' ? 'absolute-system'
        : specifier === controllerFdRoute ? 'verified-source-fd'
        : specifier === '/proc/self/exe' ? 'current-node'
        : specifier.startsWith('/proc/self/fd/') ? 'inherited-image'
        : specifier === stateCommand ? 'fixed-controller-executable'
        : mechanism === 'dlopen' ? 'initial-seed'
        : targetObject.kind === 'elf' ? 'fixed-runtime'
        : specifier.startsWith('/') ? 'fixed-command-argument' : 'worker-module-url';
      if (mode !== expected) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE');
    }
    if (mode === 'verified-source-fd') {
      if (sourceObject?.root !== 'controller' || sourceObject.path !== controllerFdSource || targetObject?.root !== 'controller' ||
          targetObject.path !== controllerFdTarget || targetObject.id !== inventory.nativeAddon.addon ||
          assertion.edge.mechanism !== 'dlopen' || assertion.edge.specifier !== controllerFdRoute || assertion.aliases.length ||
          assertion.entry.root !== 'controller' || assertion.entry.path !== controllerFdTarget) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['verified-controller-source-fd']);
      let path = posix.relative(posix.dirname(sourceObject.path), targetObject.path);
      if (!path.startsWith('.')) path = `./${path}`;
      const edge = { ...assertion.edge, mechanism: 'require', specifier: path };
      projected.set(hashJson(edge), { edge, entry: { mode: 'module-relative', root: 'controller', path: targetObject.path }, aliases: [] });
      continue;
    }
    if (['inherited-image', 'current-node', 'initial-seed'].includes(mode)) {
      const source = objects.get(assertion.edge.from), target = objects.get(assertion.edge.to);
      const specifier = assertion.edge.specifier;
      const sourcePath = source?.path;
      if (source?.root !== 'controller' || assertion.aliases.length || assertion.entry.root !== target?.root ||
          assertion.entry.path !== target.path) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE');
      if (assertion.entry.mode === 'current-node') {
        if (sourcePath !== 'native-control/src/service-status-host-launch.js' || specifier !== '/proc/self/exe' ||
            assertion.edge.mechanism !== 'exec' || target.root !== 'controller' || target.path !== 'runtime/bin/node' || target.kind !== 'elf') fail('FIRST_INSTALL_CLOSURE_INCOMPLETE');
      } else {
        const profile = {
          '/proc/self/fd/4': ['native-control/src/service-status-host-launch.js', 'native-control/build/Release/service-status-host', 'exec'],
          '/proc/self/fd/5': ['native-control/src/service-status-worker-entrypoint.js', 'native-control/build/Release/service-status-bridge.node', 'dlopen'],
          '/proc/self/fd/6': ['native-control/src/service-status-worker-entrypoint.js', 'native-control/build/Release/native_control.node', 'dlopen'],
          '../build/Release/service-status-bridge.node': ['native-control/src/service-linux-status-bootstrap.js', 'native-control/build/Release/service-status-bridge.node', 'dlopen'],
        }[specifier];
        if (!profile || sourcePath !== profile[0] || target.root !== 'controller' || target.path !== profile[1] ||
            assertion.edge.mechanism !== profile[2] || (assertion.entry.mode === 'initial-seed') !==
            (specifier === '../build/Release/service-status-bridge.node')) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE');
        if (specifier === '/proc/self/fd/4') continue; // H is already a measured actor root.
        let path = posix.relative(posix.dirname(source.path), target.path);
        if (!path.startsWith('.')) path = `./${path}`;
        const edge = { ...assertion.edge, mechanism: 'require', specifier: path };
        projected.set(hashJson(edge), { edge, entry: { mode: 'module-relative', root: 'controller', path: target.path }, aliases: [] });
      }
      continue;
    }
    if (mode === 'fixed-controller-executable') {
      if (sourceObject?.path !== stateExecutor || targetObject?.path !== stateHelper ||
          sourceObject.root !== 'controller' || targetObject.root !== 'controller' ||
          assertion.edge.mechanism !== 'exec' || assertion.edge.specifier !== stateCommand ||
          assertion.entry.root !== 'controller' || assertion.entry.path !== stateHelper || assertion.aliases.length) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE');
      continue;
    }
    if (mode === 'fixed-command-argument') {
      if (sourceObject?.path !== 'native-control/src/service-linux-install-observation.js' || sourceObject.root !== 'controller' ||
          targetObject?.root !== 'controller' || targetObject.path !== 'native-control/scripts/observe-linux-first-install-process.mjs' ||
          assertion.edge.mechanism !== 'exec' || assertion.edge.specifier !== `${FIRST_INSTALL_FIXED.generationPath}/controller/${targetObject.path}` ||
          assertion.entry.root !== 'controller' || assertion.entry.path !== targetObject.path || assertion.aliases.length) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE');
      let path = posix.relative(posix.dirname(sourceObject.path), targetObject.path);
      if (!path.startsWith('.')) path = `./${path}`;
      const edge = { ...assertion.edge, specifier: path };
      projected.set(hashJson(edge), { edge, entry: { mode: 'worker-module-url', root: 'controller', path: targetObject.path }, aliases: [] });
      continue;
    }
    // Controller Node/Bun are fixed no-extension ELF files, not Node modules.
    // Their exact bytes and ELF routes are checked by the separate ELF model.
    if ([sourceObject, targetObject].some((object) => object?.kind === 'elf' && object.root === 'controller' &&
        object.id !== inventory.actors.host)) continue;
    if (mode !== 'package-exact-file') { projected.set(hashJson(assertion.edge), assertion); continue; }
    const source = objects.get(assertion.edge.from), target = objects.get(assertion.edge.to);
    if (source?.root !== 'controller' || target?.root !== 'controller' || source.kind !== 'javascript' ||
        !['import', 'require'].includes(assertion.edge.mechanism) || !Array.isArray(assertion.aliases)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE');
    let specifier = posix.relative(posix.dirname(source.path), target.path);
    if (!specifier.startsWith('.')) specifier = `./${specifier}`;
    const edge = { ...assertion.edge, specifier };
    // This is a physical-route projection ONLY. The exact actual Node package
    // selection is separately checked below; the final graph keeps real edges.
    projected.set(hashJson(edge), { edge, entry: { mode: 'module-relative', root: 'controller',
      path: posix.join(posix.dirname(source.path), specifier) }, aliases: [] });
  }
  const assertions = [...projected.values()].sort((a, b) => compareControllerLoadEdges(a.edge, b.edge));
  const reachable = new Set(), pending = Object.values(inventory.actors);
  while (pending.length) {
    const id = pending.pop(); if (reachable.has(id)) continue;
    reachable.add(id);
    pending.push(...assertions.filter((item) => item.edge.from === id).map((item) => item.edge.to));
  }
  const kept = inventory.objects.filter((object) => object.kind === 'package-metadata' || reachable.has(object.id));
  const ids = new Set(kept.map((object) => object.id));
  const routes = assertions.filter((item) => ids.has(item.edge.from) && ids.has(item.edge.to));
  return { ...inventory, objects: kept, loadEdges: routes.map((item) => item.edge), loadPathAssertions: routes };
}

// Fixed Node 26.12.1, default import/require conditions, declared roots only.
// Supported: literal package exports/conditions, main, exact subpaths and CJS
// file/directory suffix probes. Patterns/import maps/arrays and custom loaders
// are refused rather than approximated. No candidate module is evaluated.
async function packageRoute({ root, assertion, objects, discover = false }) {
  const objectMap = objects instanceof Map ? objects : new Map(objects.map((object) => [object.id, object]));
  const from = objectMap.get(assertion.edge.from), target = objectMap.get(assertion.edge.to);
  const refuse = (reason) => fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', [reason], from ? [{ root: from.root, path: from.path, reason }] : []);
  if (!from || (!discover && !target) || from.root !== 'controller' || (!discover && target.root !== 'controller') ||
      !['import', 'require'].includes(assertion.edge.mechanism) || typeof assertion.edge.specifier !== 'string') refuse('package-route');
  const mechanism = assertion.edge.mechanism, specifier = assertion.edge.specifier;
  const importer = join(root, pathName(from.path));
  const contained = async (path) => {
    const physical = await realpath(path);
    if (!physical.startsWith(`${root}/`)) refuse('package-root-escape');
    return physical;
  };
  if (await contained(importer) !== importer) refuse('importer-physical-route');
  const metadataPaths = new Set();
  const exists = async (path) => {
    try { return await lstat(path); } catch (error) { if (error?.code === 'ENOENT') return null; throw error; }
  };
  const metadata = async (path) => {
    const physical = await contained(path), name = posix.relative(root, physical);
    if (![...objectMap.values()].some((object) => object.root === 'controller' && object.path === name && object.kind === 'package-metadata')) refuse('uncommitted-package-metadata');
    metadataPaths.add(name);
    const value = parseStrictJsonBytes((await regular(physical, 65536)).bytes, { maxBytes: 65536, maxDepth: 16, maxNodes: 10000 });
    if (!value || Array.isArray(value) || typeof value !== 'object') refuse('package-metadata');
    return value;
  };
  const scope = async (path) => {
    for (let directory = dirname(path); directory.startsWith(root); directory = dirname(directory)) {
      if (posix.basename(directory) === 'node_modules') break;
      const json = join(directory, 'package.json');
      if (await exists(json)) return { directory, value: await metadata(json) };
      if (directory === root) break;
    }
    return null;
  };
  const conditions = new Set(['node', 'node-addons', 'module-sync', mechanism]);
  const conditional = (value) => {
    if (typeof value === 'string') return value;
    if (value === null) return null;
    if (!value || Array.isArray(value) || typeof value !== 'object' || Object.keys(value).some((key) => /^\d+$/.test(key))) refuse('unsupported-package-conditions');
    for (const [condition, item] of Object.entries(value)) {
      if (condition === 'default' || conditions.has(condition)) {
        const selected = conditional(item);
        if (selected !== undefined) return selected;
      }
    }
    return undefined;
  };
  const asFile = async (path) => {
    const candidates = mechanism === 'require' ? [path, `${path}.js`, `${path}.json`, `${path}.node`] : [path];
    for (const candidate of candidates) {
      const st = await exists(candidate);
      if (st) { const physical = await contained(candidate); if ((await lstat(physical)).isFile()) return { lexical: candidate, physical }; }
    }
    return null;
  };
  const legacy = async (path, depth = 0) => {
    if (depth > 2) refuse('package-main-cycle');
    const file = await asFile(path); if (file) return file;
    const st = await exists(path);
    if (!st || !(await lstat(await contained(path))).isDirectory()) return null;
    if (mechanism !== 'require') refuse('unsupported-esm-directory');
    const json = join(path, 'package.json');
    if (await exists(json)) {
      const value = await metadata(json);
      if (value.main !== undefined) {
        if (typeof value.main !== 'string' || value.main.startsWith('/') || value.main.includes('\\')) refuse('package-main');
        const selected = await legacy(join(path, value.main), depth + 1); if (selected) return selected;
      }
    }
    return asFile(join(path, 'index'));
  };
  let selected;
  if (specifier.startsWith('./') || specifier.startsWith('../')) {
    const path = posix.normalize(join(dirname(importer), specifier));
    if (!path.startsWith(`${root}/`)) refuse('package-root-escape');
    selected = mechanism === 'require' ? await legacy(path) : await asFile(path);
  } else {
    if (specifier.startsWith('#') || specifier.startsWith('/') || isBuiltin(specifier) || /[\\%:]/.test(specifier)) refuse('unsupported-package-specifier');
    const parts = specifier.split('/'), count = specifier.startsWith('@') ? 2 : 1;
    const name = parts.slice(0, count).join('/');
    if (!/^(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+$/.test(name) || parts.some((part) => !part || part === '.' || part === '..')) refuse('package-name');
    const key = parts.length === count ? '.' : `./${parts.slice(count).join('/')}`;
    const own = await scope(importer);
    let packageRoot;
    if (own?.value.name === name && own.value.exports !== undefined) packageRoot = own.directory;
    else for (let path = dirname(importer); path.startsWith(root); path = dirname(path)) {
      if (posix.basename(path) !== 'node_modules') {
        const candidate = join(path, 'node_modules', name);
        if (await exists(candidate)) { await contained(candidate); packageRoot = candidate; break; }
      }
      if (path === root) break;
    }
    if (!packageRoot) refuse('package-not-found-in-declared-root');
    const json = join(packageRoot, 'package.json');
    const pkg = await exists(json) ? await metadata(json) : {};
    if (pkg.name !== undefined && pkg.name !== name) refuse('package-name-mismatch');
    if (pkg.exports !== undefined) {
      let exports = pkg.exports;
      if (exports && typeof exports === 'object' && !Array.isArray(exports)) {
        const keys = Object.keys(exports);
        if (keys.some((item) => item.startsWith('.')) && keys.some((item) => !item.startsWith('.'))) refuse('unsupported-package-exports');
        if (keys.some((item) => item.startsWith('.'))) {
          if (Object.hasOwn(exports, key)) exports = exports[key];
          else if (name === '@gjc-remote/shared' && pkg.version === '0.4.0-rc.16' && exports['./*'] === './*' &&
              keys.filter((item) => item.includes('*')).every((item) => item === './*') && key.startsWith('./')) exports = key;
          else if (keys.some((item) => item.includes('*'))) refuse('unsupported-package-exports-pattern');
          else exports = null;
        }
        else if (key !== '.') exports = null;
      } else if (key !== '.') exports = null;
      const route = conditional(exports);
      if (typeof route !== 'string' || !route.startsWith('./') || /[\\%*]/.test(route) ||
          route.slice(2).split('/').some((part) => !part || part === '.' || part === '..' || part === 'node_modules')) refuse('package-exports-target');
      const lexical = join(packageRoot, route);
      const physical = await contained(lexical);
      if (!(await lstat(physical)).isFile()) refuse('package-exports-file');
      selected = { lexical, physical };
    } else if (key !== '.') selected = await legacy(join(packageRoot, key.slice(2)));
    else {
      if (pkg.main !== undefined && typeof pkg.main !== 'string') refuse('package-main');
      const main = pkg.main ?? 'index.js';
      if (main.startsWith('/') || main.includes('\\')) refuse('package-main');
      selected = mechanism === 'require' ? await legacy(join(packageRoot, main)) : await asFile(join(packageRoot, main));
      // Node's ESM legacy main fallback is intentionally supported only when
      // the declared main names an exact file. No deprecated implicit probing.
    }
  }
  if (!selected || (!discover && (selected.physical !== join(root, target.path) ||
      assertion.entry?.root !== 'controller' || assertion.entry.path !== posix.relative(root, selected.lexical)))) refuse('package-condition-or-nearer-match');
  const targetScope = await scope(selected.physical);
  if (mechanism === 'require' && (selected.physical.endsWith('.mjs') ||
      (selected.physical.endsWith('.js') && targetScope?.value.type === 'module'))) refuse('unsupported-require-esm');
  const measured = await regular(selected.physical);
  if (!discover && target.sha256 !== undefined && (target.sha256 !== hash(measured.bytes) || target.byteLength !== measured.bytes.length)) refuse('package-final-bytes');
  return { path: posix.relative(root, selected.physical), ...commitment(measured.bytes), metadataPaths: [...metadataPaths].sort(utf8Compare) };
}
export async function verifyFirstInstallPackageRoute(input) {
  return packageRoute({ root: input.root, assertion: input.assertion, objects: input.objects });
}

// Practical nonprivileged evidence generator for the actual staged source. It
// computes the input tree commitment, exact JS site offsets and ELF load facts;
// it does NOT turn finite-site guesses into a complete specification. The
// returned unresolved paths/reasons are work items, never approval authority.
// Example (run under the same stripped Node 26.12.1 that will be staged):
// const evidence = await describeFirstInstallOfflineInputs({controllerRoot,
//   systemRoot, releaseDirectory, sourceCommit, aliases: []});
// write evidence.reviewedTreeSha256 into the inputs JSON and use its measured
// objects/sites/routes to author the canonical full load-specification. Unknown
// dynamic sites, Bun/peer bindings and OS namespace enforcement still need the
// external reviewed declarations; prepare refuses any incomplete result.
export async function describeFirstInstallOfflineInputs({ controllerRoot, systemRoot, releaseDirectory, sourceCommit, aliases, additionalEntrypoints = [] }) {
  checkFirstInstallOfflineIdentity();
  loadEcmaParser();
  if (!/^[a-f0-9]{40}$/.test(sourceCommit) || !Array.isArray(aliases) || !Array.isArray(additionalEntrypoints)) fail('FIRST_INSTALL_INPUT_INVALID');
  const fullTree = {};
  const roots = { controller: controllerRoot, system: systemRoot };
  const platformReferences = await platformSlotReferences(sourceRoot, controllerRoot);
  for (const root of ['controller', 'system']) fullTree[root] = await inventoryFirstInstallTree(roots[root],
    aliases.filter((alias) => alias.root === root));
  const objects = fullTree.controller.filter((file) => file.kind === 'file').map((file) => ({
    id: `o${hash(Buffer.from(file.path)).slice(0, 32)}`, root: 'controller', path: file.path,
    kind: file.path.endsWith('.json') ? 'package-metadata' : /\.(?:js|mjs|cjs)$/.test(file.path) ? 'javascript' : 'data',
    byteLength: file.byteLength, sha256: file.sha256,
  }));
  const observations = [], unresolved = [], pending = [], visited = new Set();
  const required = { controller: new Set(), system: new Set() };
  const enqueue = (root, path) => { pathName(path); if (!['controller', 'system'].includes(root)) fail('FIRST_INSTALL_INPUT_INVALID'); pending.push({ root, path }); };
  for (const path of ['native-control/src/service-entrypoint.js', 'native-control/src/service-linux-status-bootstrap.js',
    'native-control/src/service-status-worker-entrypoint.js', peerEntrypoint, 'bot/src/host-registry.js', 'runtime/bin/node', 'runtime/bin/bun',
    'native-control/build/Release/native_control.node', 'native-control/build/Release/service-status-bridge.node', 'native-control/build/Release/service-status-host']) enqueue('controller', path);
  for (const path of ['usr/bin/env', 'usr/bin/systemctl']) enqueue('system', path);
  for (const item of additionalEntrypoints) { exact(item, ['root', 'path']); enqueue(item.root, item.path); }
  for (const path of [launcherPath, 'package.json', 'native-control/package.json', 'shared/package.json', originalDaemonTemplate, originalBotTemplate,
    'native-control/release-keys/trusted.json', 'native-control/deployment-keys/application-trusted.json', 'native-control/deployment-keys/shawl-trusted.json']) required.controller.add(path);
  const physical = async (root, path) => {
    const actual = await realpath(join(roots[root], path));
    if (!actual.startsWith(`${roots[root]}/`)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['load-root-escape']);
    return relative(roots[root], actual);
  };
  while (pending.length) {
    const requested = pending.shift(), root = requested.root;
    let path;
    try { path = await physical(root, requested.path); }
    catch (error) { unresolved.push({ root, path: requested.path, reason: error?.missing?.[0] ?? 'reachable-file-not-staged' }); continue; }
    const key = `${root}:${path}`;
    if (visited.has(key)) continue;
    visited.add(key);
    const file = fullTree[root].find((item) => item.kind === 'file' && item.path === path);
    if (!file) { unresolved.push({ root, path, reason: 'reachable-file-not-staged' }); continue; }
    required[root].add(path);
    const base = roots[root];
    const read = root === 'controller' && /\.(?:js|mjs|cjs)$/.test(path)
      ? await readFirstInstallDiscoveryJavascript({ originalRoot: sourceRoot, controllerRoot, path })
      : await regular(join(base, path));
    const bytes = read.bytes;
    const subject = { root, path, ...commitment(bytes),
      ...(read.copiedSource ? { copiedSource: read.copiedSource, emittedFrom: read.emittedFrom } : {}) };
    try {
      if (/\.(?:js|mjs|cjs)$/.test(path)) {
        const loads = await inspectStagedJavascript(base, path, bytes);
        const vendorMetadata = pinnedVendorPackagePath(path);
        if (vendorMetadata) required[root].add(vendorMetadata);
        const routes = [];
        for (const site of loads) {
          if (site.specifier === null) { unresolved.push({ root, path, offset: site.offset, reason: `finite-${site.loader.toLowerCase()}-site` }); continue; }
          if (['import', 'require'].includes(site.loader) && isBuiltin(site.specifier)) continue;
          try {
            if (root === 'controller' && ['import', 'require'].includes(site.loader)) {
              const importer = objects.find((object) => object.path === path);
              const selected = await packageRoute({ root: base, objects, discover: true,
                assertion: { edge: { from: importer.id, mechanism: site.loader, specifier: site.specifier } } });
              routes.push({ offset: site.offset, specifier: site.specifier, selected });
              enqueue(root, selected.path);
              for (const metadata of selected.metadataPaths) required[root].add(metadata);
            } else if (site.loader === 'Worker' && site.specifier.startsWith('.')) {
              const selected = await physical(root, posix.join(posix.dirname(path), site.specifier));
              routes.push({ offset: site.offset, specifier: site.specifier, selected: { path: selected } });
              enqueue(root, selected);
            } else if (site.loader === 'dlopen' && site.definitionOffset !== undefined &&
                path === 'native-control/src/service-linux-status-bootstrap.js') {
              const selected = await physical(root, posix.join(posix.dirname(path), site.specifier));
              enqueue(root, selected);
              routes.push({ offset: site.offset, definitionOffset: site.definitionOffset, specifier: site.specifier, selected: { path: selected } });
            } else if (site.verifiedSourceFd) {
              const selected = await physical('controller', controllerFdTarget);
              const actual = (await regular(join(roots.controller, selected), 16 * 1024 * 1024)).bytes;
              enqueue('controller', selected);
              routes.push({ offset: site.offset, specifier: site.specifier, selected: { root: 'controller', path: selected, ...commitment(actual) },
                profile: site.verifiedSourceFd, metadataVerification: 'required-during-prepare-and-inspect',
                inheritedDescriptor: false, runtimeSameObjectProof: false });
            } else if (['/proc/self/fd/4', '/proc/self/fd/5', '/proc/self/fd/6', '/proc/self/exe'].includes(site.specifier)) {
              const selected = { '/proc/self/fd/4': 'native-control/build/Release/service-status-host',
                '/proc/self/fd/5': 'native-control/build/Release/service-status-bridge.node',
                '/proc/self/fd/6': 'native-control/build/Release/native_control.node', '/proc/self/exe': 'runtime/bin/node' }[site.specifier];
              enqueue('controller', selected); routes.push({ offset: site.offset, specifier: site.specifier, selected: { path: selected } });
            } else if ((systemCommands.has(site.specifier) || site.specifier === stateCommand) &&
                ['spawnSync', 'execFileSync'].includes(site.loader)) {
              const product = site.specifier === stateCommand;
              const commandRoot = product ? 'controller' : 'system';
              const selected = await physical(commandRoot, product ? stateHelper : site.specifier.slice(1));
              if (product && selected !== stateHelper) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['host-state-executable']);
              enqueue(commandRoot, selected);
              const codeInputs = [];
              for (const input of site.argumentsProfile?.codeInputs ?? []) {
                const inputPath = await physical(input.root, input.path);
                const measured = (await regular(join(roots[input.root], inputPath))).bytes;
                codeInputs.push({ ...input, path: inputPath, ...commitment(measured), runtimeTransferProof: false });
                enqueue(input.root, inputPath);
              }
              routes.push({ offset: site.offset, specifier: site.specifier, selected: { root: commandRoot, path: selected },
                argumentsProfile: site.argumentsProfile, codeInputs, unrestrictedSubprocessClosure: false });
              if (!site.argumentsProfile || site.argumentsProfile.kind === 'unsupported-fixed-subprocess-arguments') {
                unresolved.push({ root, path, offset: site.offset, reason: 'fixed-subprocess-arguments' });
              }
            } else unresolved.push({ root, path, offset: site.offset, reason: `finite-${site.loader.toLowerCase()}-site` });
          } catch (error) { unresolved.push({ root, path, offset: site.offset, reason: error?.missing?.[0] ?? 'unsupported-package-route' }); }
        }
        observations.push({ ...subject, kind: 'javascript', loads, routes });
      } else if (bytes.length >= 4 && bytes.readUInt32LE(0) === 0x464c457f) {
        const elf = inspectFirstInstallElf(bytes), dependencies = [];
        observations.push({ ...subject, kind: 'elf', ...elf, dependencies });
        if (elf.interpreter) { const selected = await physical('system', elf.interpreter.slice(1)); enqueue('system', selected); dependencies.push({ name: elf.interpreter, root: 'system', path: selected }); }
        const search = referenceSearch({ root, path }, elf);
        for (const name of elf.needed) {
          let selected;
          for (const candidate of search) {
            try { selected = { root: candidate.root, path: await physical(candidate.root, posix.join(candidate.path, name)) }; break; }
            catch (error) { if (error?.code !== 'ENOENT') throw error; }
          }
          if (!selected) unresolved.push({ root, path, reason: `missing-elf-${name}` });
          else { enqueue(selected.root, selected.path); dependencies.push({ name, ...selected }); }
        }
      }
    } catch (error) {
      const offset = error?.unresolved?.find((item) => Number.isSafeInteger(item.offset))?.offset;
      unresolved.push({ root, path, reason: error?.missing?.[0] ?? 'unsupported-load-form',
        ...(offset === undefined ? {} : { offset }) });
    }
  }
  const selectedAliases = [];
  if (required.controller.has('bot/node_modules/ws/wrapper.mjs')) {
    for (const path of peerWsFiles.keys()) required.controller.add(path);
  }
  for (const alias of aliases) {
    const destination = await physical(alias.root, alias.path);
    if ([...required[alias.root]].some((path) => path === destination || path.startsWith(`${destination}/`))) {
      selectedAliases.push(alias); required[alias.root].add(alias.path);
    }
  }
  const tree = {};
  for (const root of ['controller', 'system']) tree[root] = fullTree[root].filter((file) => required[root].has(file.path) ||
    (file.kind === 'directory' && [...required[root]].some((path) => path.startsWith(`${file.path}/`))));
  for (const root of ['controller', 'system']) for (const path of required[root]) if (!tree[root].some((file) => file.path === path)) {
    unresolved.push({ root, path, reason: 'required-file-not-staged' });
  }
  const release = await releaseEvidence(releaseDirectory, join(releaseDirectory, FIRST_INSTALL_FIXED.signatureName));
  for (const check of [checkLauncher, checkPeerFiles]) {
    try { check(tree.controller); }
    catch (error) { unresolved.push({ root: 'controller', path: check === checkLauncher ? launcherPath : 'bot/node_modules/ws', reason: error.missing[0] }); }
  }
  return { schemaVersion: 1, kind: 'gjc-first-install-offline-input-evidence', approval: 'unapproved', complete: false,
    sourceCommit, nodeVersion: process.versions.node, ecmaParser: FIRST_INSTALL_ECMA_PARSER, sourceTreeSha256: hashJson(fullTree.controller),
    loaderNamespace: FIRST_INSTALL_LOADER, osTrust: osTrust(tree.system),
    reviewedTreeSha256: hashJson(tree.controller), tree, aliases: selectedAliases,
    fixedGeneratedJavascript: [{ path: policyBindingPath, mode: 0o444, ...commitment(firstInstallPolicyBindingBytes()) },
      { path: platformBindingPath, mode: 0o444, ...commitment(platformReferences.fixture.bytes),
        original: { mode: platformReferences.original.mode, ...commitment(platformReferences.original.bytes) },
        emittedFrom: platformBindingFixture }],
    release: { applicationFingerprint: release.applicationFingerprint, archiveSha256: release.archiveSha256 },
    observations, unresolved, requiredSpecificationKind: 'gjc-first-install-complete-load-specification' };
}

export async function materializeFirstInstallSourceSnapshot({ evidence, controllerRoot, systemRoot, output }) {
  checkFirstInstallOfflineIdentity();
  if (evidence.kind !== 'gjc-first-install-offline-input-evidence' || evidence.approval !== 'unapproved' || evidence.complete !== false ||
      !noOverlap(controllerRoot, output) || !noOverlap(systemRoot, output) || !noOverlap(sourceRoot, output) || resolve(output) !== output) fail('FIRST_INSTALL_INPUT_INVALID');
  await directory(dirname(output), true); await absent(output);
  await mkdir(output, { mode: 0o700 }); await chmod(output, 0o700);
  const result = {};
  for (const root of ['controller', 'system']) {
    const source = root === 'controller' ? controllerRoot : systemRoot;
    await directory(source);
    const target = join(output, root); await makeDirectory(target);
    for (const item of evidence.tree[root]) {
      pathName(item.path);
      if (item.kind === 'directory') {
        await makeDirectory(join(target, item.path), 0o700);
        continue;
      }
      if (item.kind === 'file') {
        const read = await regular(join(source, item.path));
        if (read.mode !== item.mode || read.bytes.length !== item.byteLength || hash(read.bytes) !== item.sha256) fail('FIRST_INSTALL_INPUT_CHANGED');
        await writeNew(join(target, item.path), read.bytes, item.mode);
      } else if (item.kind === 'symlink') {
        if (await readlink(join(source, item.path)) !== item.target || !evidence.aliases.some((alias) => alias.root === root && alias.path === item.path && alias.target === item.target)) fail('FIRST_INSTALL_LINK_INVALID');
        await makeDirectory(dirname(join(target, item.path))); await symlink(item.target, join(target, item.path));
      } else fail('FIRST_INSTALL_INPUT_INVALID');
    }
    await finishCopiedDirectories(target, evidence.tree[root]);
    const checked = await inventoryFirstInstallTree(target, evidence.aliases.filter((alias) => alias.root === root));
    if (hashJson(checked) !== hashJson(evidence.tree[root])) fail('FIRST_INSTALL_INPUT_CHANGED');
    result[`${root}Root`] = target;
  }
  return { ...result, reviewedTreeSha256: hashJson(evidence.tree.controller), sourceCommit: evidence.sourceCommit, aliases: evidence.aliases,
    unresolved: evidence.unresolved, approval: 'unapproved' };
}

export function parseFirstInstallLoadSpecification(bytes) {
  let value;
  try {
    value = parseCanonicalJsonBytes(bytes, jsonLimits);
    exact(value, ['schemaVersion', 'kind', 'inventory', 'aliases', 'javascript', 'elf', 'entrypoints', 'dataFiles', 'loaderNamespace', 'nodeVersion',
      ...(Object.hasOwn(value,'peerResolution') ? ['peerResolution'] : [])]);
    if (Object.hasOwn(value,'peerResolution')) {
      const conditions = exact(value.peerResolution,['nodeSha256','environment','execArgv','extensions','lookups']);
      if (!Array.isArray(conditions.lookups) || conditions.lookups.length < 1 || conditions.lookups.length > 2 ||
          !Array.isArray(conditions.execArgv) || !Array.isArray(conditions.extensions)) throw Error();
      for (const row of conditions.lookups) {
        exact(row,['from','specifier','offset','searchPaths']);
        if (!Array.isArray(row.searchPaths) || row.searchPaths.length > 32) throw Error();
      }
    }
    if (value.schemaVersion !== 1 || value.kind !== 'gjc-first-install-complete-load-specification') throw Error();
    if (value.nodeVersion !== FIRST_INSTALL_FIXED.nodeVersion) throw Error();
    const { loadPathAssertions, ...graph } = value.inventory;
    validateFirstInstallGraph({ ...graph, objects: graph.objects.map((object) => ({ ...object, byteLength: 1, sha256: '0'.repeat(64) })) }, value.entrypoints);
    parseControllerInventorySpecification(canonicalJsonBytes(maintainedSpecification(value.inventory), jsonLimits));
    if (!value.inventory.profileRequirements.includes('complete-first-exec-closure') ||
        value.inventory.profileRequirements.some((name) => /development|not-closure/.test(name)) ||
        !Array.isArray(value.aliases) || !Array.isArray(value.javascript) || !Array.isArray(value.elf) || !Array.isArray(value.dataFiles) ||
        !value.javascript.length || !value.elf.length) throw Error();
    exact(value.entrypoints, ['bin', 'env', 'node', 'bun', 'installer', 'bootstrap', 'worker', 'peer']);
    if (hashJson(value.loaderNamespace) !== hashJson(FIRST_INSTALL_LOADER)) throw Error();
    for (const alias of value.aliases) { exact(alias, ['root', 'path', 'target']); if (!['controller', 'system'].includes(alias.root)) throw Error(); pathName(alias.path); }
    return value;
  } catch { fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['complete-load-specification']); }
}
function osTrust(reference) {
  return { profile: FIRST_INSTALL_LOADER.kind, referenceSha256: hashJson(reference), liveSystemVerified: false };
}

// Only the product's own search paths are under candidate control. The
// reference shows ABI/dependency compatibility, not the host's cache, NSS,
// hwcaps, preload policy or effective library selection.
const libraryDirectory = /^(?:usr\/)?lib(?:64|\/x86_64-linux-gnu(?:\/systemd)?)?$/;
function referenceSearch(object, elf) {
  if (elf.rpath.length || (elf.interpreter !== null && elf.interpreter !== '/lib64/ld-linux-x86-64.so.2')) {
    fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['unsupported-elf-loader']);
  }
  const search = elf.runpath.flatMap((text) => text.split(':')).map((route) => {
    const path = route.startsWith('$ORIGIN/') ? posix.join(posix.dirname(object.path), route.slice(8))
      : object.root === 'system' && route.startsWith('/') ? route.slice(1) : null;
    if (!path || path === '..' || path.startsWith('../') || path.includes('$') ||
        (object.root === 'system' && !libraryDirectory.test(path))) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['elf-search-path']);
    return { root: object.root, path };
  });
  return search.concat(['lib/x86_64-linux-gnu', 'usr/lib/x86_64-linux-gnu', 'lib', 'usr/lib'].map((path) => ({ root: 'system', path })));
}

// The private build wrapper is not deployed. The public controller underneath
// it becomes root-owned, but the peer, daemon and status reader are nonroot.
// Mode checks are necessary, not proof of effective access on the guest.
function checkControllerAccess(tree) {
  for (const { kind, mode } of tree) {
    if (kind === 'symlink') continue; // already checked against exact aliases
    if (kind === 'directory' ? ![0o555, 0o755].includes(mode) :
        kind !== 'file' || ![0o444, 0o644, 0o555, 0o755].includes(mode)) {
      fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['controller-access-mode']);
    }
  }
}

function checkLauncher(tree) {
  const launcher = tree.find((file) => file.path === launcherPath);
  if (launcher?.kind !== 'file' || launcher.sha256 !== launcherSha256 ||
      tree.some((file) => ['runtime/bin/gjc-remote-service', 'node_modules/.bin/node'].includes(file.path))) {
    fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['fixed-bash-launcher']);
  }
  for (const path of ['runtime/bin/node', 'runtime/bin/bun', 'native-control/src/service-entrypoint.js',
    'native-control/build/Release/service-status-host', stateHelper, controllerFdTarget]) {
    if (!tree.some((file) => file.path === path && file.kind === 'file' && file.mode === 0o555)) {
      fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['protected-executable-mode']);
    }
  }
  for (const path of ['native-control/package.json', controllerPolicy, controllerManifest, `${controllerManifest}.sig`]) {
    if (tree.some((file) => file.path === path && (file.mode !== 0o444 || file.kind !== 'file'))) {
      fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['protected-package-mode']);
    }
  }
  return { path: launcher.path, sha256: launcher.sha256, byteLength: launcher.byteLength };
}

function checkPeerFiles(tree) {
  for (const [path, sha256] of peerWsFiles) {
    if (!tree.some((file) => file.kind === 'file' && file.path === path && file.sha256 === sha256)) {
      fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['flag-free-peer-package']);
    }
  }
}

// The product slot stays null. Only the reviewed test-guest template is
// accepted as input to the full first-install load graph, never a late patch.
async function checkInstallSlot(controller, tree) {
  const expected = await regular(join(sourceRoot, installTemplate), 16384);
  const actual = await regular(join(controller, installSlot), 16384);
  const slot = tree.find((item) => item.path === installSlot);
  if (slot?.kind !== 'file' || slot.mode !== 0o444 || actual.mode !== slot.mode ||
      slot.sha256 !== hash(expected.bytes) || !expected.bytes.equals(actual.bytes)) {
    fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['direct-install-slot']);
  }
}

async function verifyLoadClosureUnchecked(roots, specification, inventories) {
  if (hashJson(specification.loaderNamespace) !== hashJson(FIRST_INSTALL_LOADER)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['os-profile']);
  if (((await directory(roots.controller)).mode & 0o7777n) !== 0o755n) {
    fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['controller-access-mode']);
  }
  checkControllerAccess(inventories.controller);
  const launcher = checkLauncher(inventories.controller);
  checkPeerFiles(inventories.controller);
  if (hash((await regular(join(roots.controller, launcher.path))).bytes) !== launcher.sha256) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['fixed-bash-launcher']);
  const objects = new Map(specification.inventory.objects.map((object) => [object.id, object]));
  for (const object of objects.values()) {
    if (object.root !== 'system') continue;
    const command = object.path === 'usr/bin/env' || systemCommands.has(`/${object.path}`);
    if (object.kind !== 'elf' || (!command && !(libraryDirectory.test(posix.dirname(object.path)) &&
        /^(?:lib|ld-)[A-Za-z0-9_.+-]+\.so(?:\.[0-9]+)*$/.test(posix.basename(object.path))))) {
      fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['system-elf-reference']);
    }
  }
  const edges = specification.inventory.loadEdges;
  const lookup = (id) => { const object = objects.get(id); if (!object) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['load-target']); return object; };
  const readObject = async (id) => { const object = lookup(id); return (await regular(join(roots[object.root], object.path))).bytes; };
  const entry = specification.entrypoints;
  if (entry.bootstrap !== specification.inventory.actors.bootstrap || entry.worker !== specification.inventory.actors.worker ||
      lookup(entry.bootstrap).root !== 'controller' || lookup(entry.bootstrap).path !== 'native-control/src/service-linux-status-bootstrap.js' ||
      lookup(entry.worker).root !== 'controller' || lookup(entry.worker).path !== 'native-control/src/service-status-worker-entrypoint.js') {
    fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['fixed-status-actor-entrypoints']);
  }
  const requireAbsent = async (path) => {
    try { await lstat(path); } catch (error) { if (error?.code === 'ENOENT') return; throw error; }
    fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['unmodelled-loader-namespace']);
  };
  for (const name of ['env', 'node', 'bun']) if (lookup(entry[name]).kind !== 'elf') fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', [name]);
  if (lookup(entry.node).root !== 'controller' || lookup(entry.node).path !== 'runtime/bin/node' ||
      lookup(entry.bun).root !== 'controller' || lookup(entry.bun).path !== 'runtime/bin/bun') fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['fixed-runtime-path']);
  if (specification.nodeVersion !== process.versions.node || hash(await readObject(entry.node)) !==
      hash((await regular(await realpath(process.execPath))).bytes)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['actual-fixed-node-image']);
  for (const name of ['installer', 'bootstrap', 'worker', 'peer']) if (lookup(entry[name]).kind !== 'javascript') fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', [name]);
  const bin = exact(entry.bin, ['root', 'path', 'target']);
  if (bin.root !== 'controller' || bin.path !== 'node_modules/.bin/gjc-remote-service' ||
      !specification.aliases.some((alias) => hashJson(alias) === hashJson(bin))) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['traditional-package-bin']);
  const installer = lookup(entry.installer), environment = lookup(entry.env);
  if (installer.root !== 'controller' || installer.path !== 'native-control/src/service-entrypoint.js' ||
      environment.root !== 'system' || await realpath(join(roots.system, 'usr/bin/env')) !== join(roots.system, environment.path) ||
      !edges.some((edge) => edge.from === entry.installer && edge.to === entry.env && edge.mechanism === 'interpreter' && edge.specifier === '/usr/bin/env') ||
      await realpath(join(roots.controller, bin.path)) !== join(roots.controller, installer.path) ||
      !(await readObject(entry.installer)).toString('utf8').startsWith('#!/usr/bin/env node\n')) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['first-interpreter-chain']);
  const requiredObjects = [
    [specification.inventory.actors.host, 'native-control/build/Release/service-status-host'],
    [specification.inventory.bridge, 'native-control/build/Release/service-status-bridge.node'],
    [specification.inventory.nativeAddon.addon, 'native-control/build/Release/native_control.node'],
    [specification.inventory.nativeAddon.manifest, controllerManifest],
    [specification.inventory.nativeAddon.signature, `${controllerManifest}.sig`],
  ];
  if (requiredObjects.some(([id, path]) => lookup(id).root !== 'controller' || lookup(id).path !== path) ||
      ![controllerPolicy, privatePolicy, privateManifest, `${privateManifest}.sig`].every((path) =>
        [...objects.values()].some((object) => object.root === 'controller' && object.path === path)) ||
      ![...objects.values()].some((object) => object.root === 'controller' && object.kind === 'javascript' && object.path === policyBindingPath)) {
    fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['purpose-separated-controller-metadata']);
  }
  if (![...objects.values()].some((object) => object.root === 'controller' && object.kind === 'javascript' && object.path === platformBindingPath)) {
    fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['fixed-platform-dependency-slot']);
  }
  const javascript = new Map(), elf = new Map(), fixedCommands = [], verifiedSourceFdLoads = [], peerAbsences = [];
  const reaches = (root, target) => {
    const queued = [root], seen = new Set();
    while (queued.length) {
      const current = queued.pop();
      if (current === target) return true;
      if (seen.has(current)) continue;
      seen.add(current);
      // An exec/interpreter edge starts another runtime and does not forward
      // this process's Node package resolution environment to its imports.
      for (const edge of edges) if (edge.from === current && ['import','require'].includes(edge.mechanism)) queued.push(edge.to);
    }
    return false;
  };
  let controllerRootChecked = false;
  const checkControllerRoot = async () => {
    if (controllerRootChecked) return;
    const object = [...objects.values()].find((item) => item.root === 'controller' && item.path === 'native-control/src/service-linux-first-install-scope.js' && item.kind === 'javascript');
    if (!object) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['fixed-controller-root-module']);
    const program = loadEcmaParser()((await readObject(object.id)).toString('utf8'), { sourceType: 'module' }).program;
    const declarations = program.body.filter((node) => node.type === 'ExportNamedDeclaration' && node.declaration?.type === 'VariableDeclaration' && node.declaration.kind === 'const')
      .flatMap((node) => node.declaration.declarations);
    const generation = declarations.find((node) => node.id.name === 'GENERATION_ROOT')?.init;
    const controller = declarations.find((node) => node.id.name === 'CONTROLLER_ROOT')?.init;
    if (generation?.type !== 'StringLiteral' || generation.value !== FIRST_INSTALL_FIXED.generationPath ||
        controller?.type !== 'TemplateLiteral' || controller.expressions.length !== 1 || controller.expressions[0].name !== 'GENERATION_ROOT' ||
        controller.quasis[0].value.cooked !== '' || controller.quasis[1].value.cooked !== '/controller') fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['fixed-controller-root-module']);
    controllerRootChecked = true;
  };
  const matched = new Set();
  const match = (from, to, mechanism, specifier) => {
    const assertion = specification.inventory.loadPathAssertions.find(({ edge }) =>
      edge.from === from && edge.to === to && edge.mechanism === mechanism && edge.specifier === specifier);
    if (!assertion) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['unmatched-load-site']);
    matched.add(assertion);
    return assertion;
  };
  match(entry.installer, entry.env, 'interpreter', '/usr/bin/env');
  match(specification.inventory.actors.host, specification.inventory.actors.command, 'exec', '/usr/bin/systemctl');
  for (const item of specification.javascript) {
    exact(item, ['object', 'sha256', 'loads']);
    if (javascript.has(item.object) || lookup(item.object).kind !== 'javascript' || !Array.isArray(item.loads)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE');
    const bytes = await readObject(item.object);
    if (hash(bytes) !== item.sha256) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['javascript-source-commitment']);
    let sites;
    try {
      const object = lookup(item.object);
      sites = await inspectStagedJavascript(roots[object.root], object.path, bytes);
    }
    catch (error) {
      const object = lookup(item.object), reason = error?.missing?.[0] ?? 'unsupported-javascript-form';
      fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', [reason], [{ root: object.root, path: object.path, reason }]);
    }
    if (sites.length !== item.loads.length) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['unlisted-javascript-load']);
    for (const [index, site] of sites.entries()) {
      const declared = exact(item.loads[index], ['offset', 'loader', 'specifier', 'targets', ...(site.definitionOffset === undefined ? [] : ['definitionOffset']),
        ...(site.argumentsProfile === undefined ? [] : ['argumentsProfile']), ...(site.verifiedSourceFd === undefined ? [] : ['verifiedSourceFd'])]);
      if (site.offset !== declared.offset || site.loader !== declared.loader || site.specifier !== declared.specifier ||
          site.definitionOffset !== declared.definitionOffset ||
          !Array.isArray(declared.targets) || !sortedUnique(declared.targets)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['javascript-load-site']);
      if (site.argumentsProfile !== undefined && hashJson(site.argumentsProfile) !== hashJson(declared.argumentsProfile)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['fixed-subprocess-arguments']);
      if (site.verifiedSourceFd !== undefined && hashJson(site.verifiedSourceFd) !== hashJson(declared.verifiedSourceFd)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['verified-controller-source-fd']);
      if (site.specifier === null) {
        const object = lookup(item.object), reason = `unresolved-${site.loader.toLowerCase()}-site`;
        fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', [reason], [{ root: object.root, path: object.path, offset: site.offset, reason }]);
      }
      const optional = specification.peerResolution?.lookups.find(row =>
        row.from === item.object && row.offset === site.offset && row.specifier === site.specifier);
      if (optional) {
        const object = lookup(item.object), peer = lookup(entry.peer);
        if (site.loader !== 'require' || object.root !== 'controller' || declared.targets.length !== 0 ||
            peer.root !== 'controller' || !['bot/src/host-registry.js','native-control/test-fixtures/service-linux-install-peer.mjs'].includes(peer.path) ||
            !reaches(entry.peer,item.object) || [entry.installer,entry.worker,entry.bootstrap].some(id=>reaches(id,item.object)) ||
            edges.some(edge=>edge.from === item.object && edge.specifier === site.specifier)) {
          fail('FIRST_INSTALL_CLOSURE_INCOMPLETE',['vendor-ws-peer-only-route']);
        }
        const metadata = pinnedVendorPackagePath(object.path);
        if (!metadata || !object.path.startsWith('node_modules/ws/')) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE',['vendor-ws-importer']);
        const metaBytes = (await regular(join(roots.controller,metadata),65536)).bytes;
        verifyPinnedVendorMetadata(object.path,metaBytes);
        const result = await provePinnedWsPeerAbsence({
          path:object.path, packageVersion:parseStrictJsonBytes(metaBytes).version, sourceBytes:bytes,
          program:loadEcmaParser()(bytes.toString('utf8'),{sourceType:'unambiguous',createImportExpressions:true,
            allowReturnOutsideFunction:true,errorRecovery:false,attachComment:false}).program,
          nodeVersion:specification.nodeVersion, specifier:site.specifier, controllerRoot:roots.controller,
          nodeSha256:specification.peerResolution.nodeSha256, environment:specification.peerResolution.environment,
          extensions:specification.peerResolution.extensions, execArgv:specification.peerResolution.execArgv,
          searchPaths:optional.searchPaths, namespace:[{runtimeRoot:'/',stagingRoot:roots.system},
            {runtimeRoot:`${FIRST_INSTALL_FIXED.generationPath}/controller`,stagingRoot:roots.controller}],
        });
        // Only reproducible logical facts enter the copied candidate. Host
        // temp paths, builder inode numbers and ownership are not deployable.
        peerAbsences.push({from:object.path,offset:site.offset,specifier:site.specifier,
          nodeSha256:result.measuredNodeSha256,environmentSha256:result.environmentSha256,probes:result.probes,
          runtimeBindingVerified:false,externalInputsRequired:result.externalInputsRequired});
      } else if (['import', 'require'].includes(site.loader) && isBuiltin(site.specifier)) {
        if (declared.targets.length) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE');
      } else {
        if (declared.targets.length !== 1) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['javascript-resolution']);
        const mechanism = ['import', 'require', 'dlopen'].includes(site.loader) ? site.loader : 'exec';
        const target = lookup(declared.targets[0]);
        const assertion = match(item.object, target.id, mechanism, site.specifier);
        if (mechanism === 'import' || mechanism === 'require') {
          await verifyFirstInstallPackageRoute({ root: roots.controller, assertion, objects });
        } else if (site.loader === 'Worker') {
          if (target.root !== 'controller' || target.kind !== 'javascript' || !site.specifier.startsWith('.') ||
              posix.join(posix.dirname(lookup(item.object).path), site.specifier) !== target.path) {
            fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['worker-module-url']);
          }
        } else if (site.specifier === '/proc/self/exe' || site.specifier === '/proc/self/fd/4') {
          if (site.loader !== 'spawn' || target.id !== (site.specifier === '/proc/self/exe' ? entry.node : specification.inventory.actors.host)) {
            fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['fixed-image-call-site']);
          }
        } else if (site.specifier === '/proc/self/fd/5' || site.specifier === '/proc/self/fd/6') {
          if (site.loader !== 'dlopen' || target.id !== (site.specifier.endsWith('5') ? specification.inventory.bridge : specification.inventory.nativeAddon.addon)) {
            fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['fixed-image-call-site']);
          }
        } else if (!site.verifiedSourceFd && site.definitionOffset === undefined && site.specifier !== stateCommand &&
            !systemCommands.has(site.specifier)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['unsupported-product-load']);
      }
      if (site.verifiedSourceFd) {
        const routes = specification.inventory.loadPathAssertions.filter((assertion) => assertion.entry.mode === 'verified-source-fd' &&
          assertion.edge.from === item.object && assertion.edge.to === specification.inventory.nativeAddon.addon &&
          assertion.edge.mechanism === 'dlopen' && assertion.edge.specifier === controllerFdRoute);
        if (routes.length !== 1 || hashJson(declared.targets) !== hashJson([specification.inventory.nativeAddon.addon])) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['verified-controller-source-fd']);
        const commitments = {};
        for (const [name, path] of Object.entries({ addon: controllerFdTarget, manifest: controllerManifest,
          signature: `${controllerManifest}.sig`, policy: controllerPolicy, package: 'native-control/package.json' })) {
          if (![...objects.values()].some((object) => object.root === 'controller' && object.path === path &&
              object.kind === (name === 'addon' ? 'native-addon' : 'package-metadata'))) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['verified-controller-metadata-object']);
          const observed = inventories.controller.find((file) => file.path === path && file.kind === 'file');
          if (!observed) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['verified-controller-metadata-object']);
          commitments[name] = { byteLength: observed.byteLength, sha256: observed.sha256 };
        }
        verifiedSourceFdLoads.push(await verifyFirstInstallControllerFdRoute({ controllerRoot: roots.controller, site, commitments }));
      }
      if (systemCommands.has(site.specifier) || site.specifier === stateCommand) {
        const profile = site.argumentsProfile;
        if (!profile || profile.kind === 'unsupported-fixed-subprocess-arguments' || declared.targets.length !== 1) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['fixed-subprocess-arguments']);
        const executable = lookup(declared.targets[0]);
        if (site.specifier === stateCommand) {
          const file = inventories.controller.find((entry) => entry.path === stateHelper);
          if (profile.kind !== 'fixed-controller-host-state' || item.sha256 !== stateExecutorSha256 ||
              lookup(item.object).path !== stateExecutor || !reaches(entry.installer, item.object) ||
              executable.kind !== 'elf' || executable.root !== 'controller' || executable.path !== stateHelper ||
              file?.kind !== 'file' || !(file.mode & 0o100) || file.sha256 !== hash(await readObject(executable.id)) ||
              !edges.some((edge) => edge.from === item.object && edge.to === executable.id &&
                edge.mechanism === 'exec' && edge.specifier === stateCommand)) {
            fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['host-state-executable']);
          }
        } else if (executable.kind !== 'elf' || executable.root !== 'system' || await realpath(join(roots.system, site.specifier.slice(1))) !==
            join(roots.system, executable.path)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['fixed-system-executable']);
        const inputs = [];
        for (const input of profile.codeInputs) {
          await checkControllerRoot();
          const object = [...objects.values()].find((entry) => entry.root === input.root && entry.path === input.path &&
            entry.kind === (input.language === 'javascript' ? 'javascript' : 'elf'));
          if (!object) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['fixed-subprocess-code-input']);
          match(item.object, object.id, 'exec', input.specifier);
          inputs.push({ ...input, ...commitment(await readObject(object.id)) });
        }
        fixedCommands.push({ from: lookup(item.object).path, offset: site.offset, executable: site.specifier,
          ...commitment(await readObject(executable.id)), argumentsProfile: profile, codeInputs: inputs, unrestrictedSubprocessClosure: false });
      }
    }
    javascript.set(item.object, item);
  }
  if (fixedCommands.filter((command) => command.executable === stateCommand).length !== 1) {
    fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['host-state-executable']);
  }
  const peerObject = (path) => [...objects.values()].find((object) =>
    object.root === 'controller' && object.kind === 'javascript' && object.path === path)?.id;
  const registry = peerObject('bot/src/host-registry.js');
  const wrapper = peerObject('bot/node_modules/ws/wrapper.mjs');
  if (lookup(entry.peer).path !== peerEntrypoint || !registry || !wrapper ||
      !edges.some((edge) => edge.from === entry.peer && edge.to === registry && edge.mechanism === 'import' &&
        edge.specifier === '../../bot/src/host-registry.js') ||
      !edges.some((edge) => edge.from === registry && edge.to === wrapper && edge.mechanism === 'import' && edge.specifier === 'ws') ||
      !['buffer-util', 'validation'].every((name) => reaches(wrapper, peerObject(`bot/node_modules/ws/lib/${name}.js`)))) {
    fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['flag-free-peer-route']);
  }
  if (specification.inventory.loadPathAssertions.filter((assertion) => assertion.entry.mode === 'verified-source-fd').length !== verifiedSourceFdLoads.length) {
    fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['verified-controller-source-fd']);
  }
  if (peerAbsences.length !== (specification.peerResolution?.lookups.length ?? 0)) {
    fail('FIRST_INSTALL_CLOSURE_INCOMPLETE',['unmatched-peer-resolution']);
  }
  for (const item of specification.elf) {
    exact(item, ['object', 'sha256', 'interpreter', 'needed', 'rpath', 'runpath', 'runtimeLoads']);
    if (elf.has(item.object) || !['elf', 'native-addon'].includes(lookup(item.object).kind) || !Array.isArray(item.needed) || !Array.isArray(item.runtimeLoads)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE');
    const bytes = await readObject(item.object);
    let observed;
    try { observed = inspectFirstInstallElf(bytes); }
    catch {
      const object = lookup(item.object), reason = 'unsupported-elf-loader';
      fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', [reason], [{ root: object.root, path: object.path, reason }]);
    }
    if (hash(bytes) !== item.sha256 || hashJson(observed.rpath) !== hashJson(item.rpath) || hashJson(observed.runpath) !== hashJson(item.runpath) ||
        hashJson(observed.needed) !== hashJson(item.needed.map((dependency) => dependency.name))) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['elf-dependency-list']);
    if (observed.interpreter === null ? item.interpreter !== null : !edges.some((edge) => edge.from === item.object &&
        edge.to === item.interpreter && edge.mechanism === 'interpreter' && edge.specifier === observed.interpreter)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['elf-interpreter']);
    if (observed.interpreter !== null) {
      match(item.object, item.interpreter, 'interpreter', observed.interpreter);
      const loader = lookup(item.interpreter);
      if (loader.root !== 'system' || await realpath(join(roots.system, observed.interpreter.slice(1))) !==
          join(roots.system, loader.path)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['elf-interpreter-route']);
    }
    const search = [];
    for (const { root, path } of referenceSearch(lookup(item.object), observed)) {
      if (root === 'controller') {
        if (await realpath(join(roots[root], path)) !== join(roots[root], path) ||
            !(await lstat(join(roots[root], path))).isDirectory()) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['elf-search-path']);
        await requireAbsent(join(roots.controller, path, 'glibc-hwcaps'));
      }
      search.push(join(roots[root], path));
    }
    for (const dependency of item.needed) {
      exact(dependency, ['name', 'object']); lookup(dependency.object);
      if (!/^[A-Za-z0-9._+-]+$/.test(dependency.name)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['elf-needed-resolution']);
      let selected;
      for (const path of search) {
        try {
          selected = await realpath(join(path, dependency.name));
          break;
        } catch (error) { if (error?.code !== 'ENOENT') throw error; }
      }
      const destination = lookup(dependency.object);
      if (!selected || selected !== join(roots[destination.root], destination.path)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['elf-search-order']);
      match(item.object, destination.id, 'dependency', `/${destination.path}`);
    }
    if (item.runtimeLoads.length) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['unsupported-elf-runtime-load']);
    elf.set(item.object, item);
  }
  if (matched.size !== specification.inventory.loadPathAssertions.length) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['unobserved-load-edge']);
  for (const object of objects.values()) {
    if ((object.kind === 'javascript' && !javascript.has(object.id)) || (['elf', 'native-addon'].includes(object.kind) && !elf.has(object.id))) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['unaccounted-executable']);
    if (object.kind === 'package-metadata' && !/\.json(?:\.sig)?$/.test(object.path)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['executable-is-not-package-metadata'], [{ root: object.root, path: object.path, reason: 'executable-is-not-package-metadata' }]);
  }
  const inheritedImages = [];
  for (const route of ['/proc/self/fd/4', '/proc/self/fd/5', '/proc/self/fd/6', '/proc/self/exe']) {
    const assertions = specification.inventory.loadPathAssertions.filter((assertion) => assertion.edge.specifier === route &&
      assertion.entry.mode === (route === '/proc/self/exe' ? 'current-node' : 'inherited-image'));
    if (assertions.length !== 1) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['fixed-image-call-site']);
    const assertion = assertions[0], from = lookup(assertion.edge.from), target = lookup(assertion.edge.to);
    if (route === '/proc/self/exe' && target.id !== entry.node) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['actual-fixed-node-image']);
    const loads = javascript.get(from.id)?.loads.filter((site) => site.specifier === route && site.targets.includes(target.id));
    if (loads?.length !== 1) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['fixed-image-call-site'], [{ root: from.root, path: from.path, reason: 'fixed-image-call-site' }]);
    const bytes = await readObject(target.id);
    inheritedImages.push({ from: from.path, offset: loads[0].offset, route, target: target.path, ...commitment(bytes), runtimeTransferProof: false });
  }
  const bootstrapSeed = javascript.get(entry.bootstrap)?.loads.filter((site) => site.definitionOffset !== undefined);
  const bridge = lookup(specification.inventory.bridge);
  if (bootstrapSeed?.length !== 1 || bootstrapSeed[0].loader !== 'dlopen' ||
      bootstrapSeed[0].specifier !== '../build/Release/service-status-bridge.node' ||
      hashJson(bootstrapSeed[0].targets) !== hashJson([bridge.id])) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['fixed-initial-seed']);
  const initialSeed = { from: lookup(entry.bootstrap).path, sourceSha256: javascript.get(entry.bootstrap).sha256,
    offset: bootstrapSeed[0].offset, definitionOffset: bootstrapSeed[0].definitionOffset,
    path: bridge.path, ...commitment(await readObject(bridge.id)), firstExecAuthority: false };
  // The external launcher is a measured first instruction, not inert data.
  const covered = new Set([...objects.values()].map((object) => `${object.root}:${object.path}`));
  covered.add(`controller:${launcher.path}`);
  for (const item of specification.dataFiles) {
    exact(item, ['root', 'path', 'reason']);
    if (item.root !== 'controller' || item.reason !== 'non-loadable-data') fail('FIRST_INSTALL_CLOSURE_INCOMPLETE');
    pathName(item.path);
    const actual = inventories[item.root].find((file) => file.path === item.path && file.kind === 'file');
    if (!actual || (actual.mode & 0o111) !== 0 || /\.(?:js|mjs|cjs|ts|mts|cts|tsx|jsx|py|pyc|sh|node|wasm|so)(?:\.|$)/.test(item.path)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['unmodelled-loadable-data']);
    if (item.reason === 'non-loadable-data') {
      const bytes = (await regular(join(roots[item.root], item.path))).bytes;
      if (bytes.length >= 4 && [0x464c457f, 0x6d736100].includes(bytes.readUInt32LE(0))) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['unmodelled-loadable-data']);
    }
    const key = `${item.root}:${item.path}`;
    if (covered.has(key)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE');
    covered.add(key);
  }
  for (const root of ['controller', 'system']) for (const file of inventories[root]) {
    if (file.kind === 'file' && !covered.has(`${root}:${file.path}`) && ![generated, specificationPath].includes(file.path)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['unlisted-tree-file']);
  }
  return { kind: 'complete-declared-load-specification', javascriptObjects: javascript.size, elfObjects: elf.size,
    launcher, osTrust: osTrust(inventories.system),
    inheritedImages, initialSeed, fixedCommands, verifiedSourceFdLoads, peerAbsences, ecmaParser: FIRST_INSTALL_ECMA_PARSER,
    javascriptSemanticExhaustiveness: 'not-established-by-static-load-inventory',
    maintainedRouteProjection: 'supported-physical-routes-only-not-execution-graph',
    independentFirstExecAuthority: false, enforcement: 'direct-reviewed-copy-v1' };
}
// Read-only declared-model check, also used by controlled fixtures. This result
// never verifies signatures, admits execution, or substitutes for prepare's
// production provenance and independently reviewed source-tree checks.
export async function verifyFirstInstallDeclaredLoads(roots, specification, inventories) {
  try {
    if (!noOverlap(roots.controller, roots.system)) fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['distinct-declared-roots']);
    for (const root of ['controller', 'system']) await directory(roots[root]);
    return await verifyLoadClosureUnchecked(roots, specification, inventories);
  }
  catch (error) {
    if (error?.code === 'FIRST_INSTALL_CLOSURE_INCOMPLETE') throw error;
    fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['declared-load-object-or-route']);
  }
}

async function releaseEvidence(directoryPath, signaturePath) {
  const manifestBytes = (await regular(join(directoryPath, FIRST_INSTALL_FIXED.manifestName), 1048576)).bytes;
  const signatureBytes = (await regular(signaturePath, 16384)).bytes;
  const checked = verifyPinnedDeploymentProvenance({ purpose: 'application', manifestBytes, signatureBytes, platform: 'linux', architecture: 'x64' });
  const manifest = checked.manifest;
  if (!matchesLinuxFirstInstallRelease(manifest) ||
      checked.manifestFingerprint !== FIRST_INSTALL_FIXED.applicationFingerprint || manifest.archive.sha256 !== FIRST_INSTALL_FIXED.archiveSha256 ||
      manifest.archive.name !== FIRST_INSTALL_FIXED.archiveName || manifest.releaseSequence !== 15 || manifest.entrypoints.daemon !== 'daemon/src/daemon.js') fail('FIRST_INSTALL_FIXED_RELEASE_MISMATCH');
  const archive = join(directoryPath, FIRST_INSTALL_FIXED.archiveName);
  const inspection = await inspectApplicationArchive({ chunks: chunks(archive), manifest });
  const wanted = new Map();
  for (const name of ['native-control/build/Release/native-control.manifest.json', 'native-control/build/Release/native-control.manifest.json.sig',
    'native-control/package.json', 'native-control/release-keys/trusted.json']) wanted.set(name, []);
  const addon = createHash('sha256');
  await consumeApplicationArchive({ chunks: chunks(archive), manifest, inspection,
    async onFile(record, byteChunks) {
      let captured = 0;
      for await (const bytes of byteChunks) {
        if (wanted.has(record.path)) { captured += bytes.length; if (captured > 1048576) fail('FIRST_INSTALL_RELEASE_INVALID'); wanted.get(record.path).push(Buffer.from(bytes)); }
        if (record.path === 'native-control/build/Release/native_control.node') addon.update(bytes);
      }
    } });
  const values = new Map([...wanted].map(([name, parts]) => [name, Buffer.concat(parts)]));
  const native = verifyPinnedNativeBuildManifest({ manifestBytes: values.get('native-control/build/Release/native-control.manifest.json'),
    signatureBytes: values.get('native-control/build/Release/native-control.manifest.json.sig'), packageBytes: values.get('native-control/package.json'),
    bundledTrustBytes: values.get('native-control/release-keys/trusted.json'), platform: 'linux', architecture: 'x64' });
  if (native.manifestFingerprint !== manifest.nativeControl.manifestFingerprint || addon.digest('hex') !== native.addonSha256) fail('FIRST_INSTALL_RELEASE_INVALID');
  return { manifest, manifestBytes, signatureBytes, applicationFingerprint: checked.manifestFingerprint,
    archiveSha256: manifest.archive.sha256, treeFingerprint: inspection.treeFingerprint, bundledNativeManifest: native.manifestFingerprint };
}
function subjects(input, networkProfile) {
  exact(input, ['hostId', 'roles', 'managementGid', 'peerUid']);
  validateServiceRoles(input.roles, 'linux');
  const fixed = { management: 1000, bot: 999, daemon: 997, recovery: 995, system: 0 };
  if (input.hostId !== 'gjc-first-install-daemon' || input.managementGid !== fixed.management ||
      input.peerUid !== fixed.bot || Object.entries(fixed).some(([role, uid]) => input.roles[role].value !== `uid:${uid}`)) {
    fail('FIRST_INSTALL_SUBJECTS_INVALID');
  }
  const target = { component: 'daemon', hostId: input.hostId }, serviceKey = serviceKeyForTarget(target);
  return { ...input, target, serviceKey, requiredGuest: FIRST_INSTALL_FIXED.guest, requiredPlatform: 'linux', requiredArchitecture: 'x64',
    releaseEntrypoint: 'daemon/src/daemon.js', credentials: 'external-HOST_TOKEN-only-not-staged',
    node: `${FIRST_INSTALL_FIXED.generationPath}/controller/runtime/bin/node`, bun: `${FIRST_INSTALL_FIXED.generationPath}/controller/runtime/bin/bun`,
    source: { kind: 'offline', applicationManifestPath: `${FIRST_INSTALL_FIXED.generationPath}/release/${FIRST_INSTALL_FIXED.manifestName}`,
      applicationSignaturePath: `${FIRST_INSTALL_FIXED.generationPath}/${FIRST_INSTALL_FIXED.signatureName}`,
      applicationArchivePath: `${FIRST_INSTALL_FIXED.generationPath}/release/${FIRST_INSTALL_FIXED.archiveName}` },
    configuration: { runtimePath: `${FIRST_INSTALL_FIXED.generationPath}/controller/runtime/bin/bun`,
      workingDirectory: '/var/lib/gjc-first-install/work', homeDirectory: '/var/lib/gjc-first-install/home', logDirectory: '/var/log/gjc-first-install' },
    expected: { serviceGeneration: 0, resourceProof: null, applicationSequenceFloor: 0 },
    environmentPath: `/etc/gjc-remote/daemon-${serviceKey}.env`, networkProfile };
}
function effects(subject) {
  const key = subject.serviceKey, generation = FIRST_INSTALL_FIXED.generationPath;
  return { approval: 'unapproved', offline: ['create-private-candidate', 'copy-and-measure-files', 'controller-only-ephemeral-signatures'],
    privilegedDispatch: false, stopDispatch: false, liveGuestWrites: false,
    futureSetup: [generation, `${generation}/controller/${stagedDaemonTemplate}`, '/etc/gjc-first-install/g003-first-install-v1',
      '/etc/gjc-first-install/g003-first-install-v1/install-attempt', '/etc/gjc-first-install/g003-first-install-v1/install-attempt/launch.json',
      '/etc/gjc-remote', `/etc/gjc-remote/daemon-${key}.env`,
      '/var/lib/gjc-first-install/work', '/var/lib/gjc-first-install/home', '/var/log/gjc-first-install', '/run/gjc-first-install/peer/registry.sock'],
    futureProduct: ['/var/lib/gjc-remote', '/var/lib/gjc-remote/service-control', '/var/lib/gjc-remote/host-state',
      '/opt/gjc-remote', '/opt/gjc-remote/.staging', '/opt/gjc-remote/releases', `/opt/gjc-remote/releases/${FIRST_INSTALL_FIXED.archiveSha256}`,
      '/etc/systemd/system/gjc-remote-daemon@.service', `/etc/systemd/system/gjc-remote-daemon@${key}.service.d`,
      `/etc/systemd/system/gjc-remote-daemon@${key}.service.d/50-gjc-release.conf`,
      `/etc/systemd/system/multi-user.target.wants/gjc-remote-daemon@${key}.service`],
    ephemeralNativeNames: 'only-names-and-effects-from-counted-native-operation-receipts',
    publication: ['authenticated-unchanged-rc15-archive-hash-release', 'generation-1-service-manifest-resource-proof',
      'root-owned-shared-template-and-instance-dropin', 'proof-owned-enable-link-and-application-reference'],
    retainedDependencies: ['generation-code-runtimes-loaders', 'release-data-and-work-home-log', 'external-environment-token',
      subject.networkProfile, 'separately-owned-real-peer'],
    namespaceLifetime: 'retained-after-installer-exit-and-original-process-stop-no-automatic-removal',
    retainedOwner: 'guest-administrator', tokenMaterial: 'not-accepted', operatorAuthorizationRequired: true, independentReviewRequired: true };
}
async function protectProductionTrust(root) {
  if (!noOverlap(root, sourceRoot)) fail('FIRST_INSTALL_ORIGINAL_REFERENCE_REQUIRED');
  for (const name of ['native-control/release-keys/trusted.json', 'native-control/deployment-keys/application-trusted.json', 'native-control/deployment-keys/shawl-trusted.json']) {
    const expected = (await regular(join(sourceRoot, name), 65536)).bytes;
    if (!(await regular(join(root, name), 65536)).bytes.equals(expected)) fail('FIRST_INSTALL_PRODUCTION_TRUST_CHANGED');
  }
}
// Never import candidate JS to discover its profile. Both the module and
// both original unit sources are part of the reviewed, measured controller.
async function networkProfileOf(root) {
  const file = await regular(join(root, networkModule), 256);
  for (const name of ['guest-loopback', 'systemd-private']) {
    if (file.mode === 0o444 && file.bytes.equals(Buffer.from(`export const FIRST_INSTALL_NETWORK = '${name}';\n`))) return name;
  }
  fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['network-profile']);
}
async function templateEvidence(root, create = false) {
  if (!noOverlap(root, sourceRoot)) fail('FIRST_INSTALL_ORIGINAL_REFERENCE_REQUIRED');
  const networkProfile = await networkProfileOf(root);
  const bot = (await regular(join(sourceRoot, originalBotTemplate), 65536)).bytes;
  if (!bot.equals((await regular(join(root, originalBotTemplate), 65536)).bytes)) fail('FIRST_INSTALL_TEMPLATE_INVALID');
  const original = (await regular(join(sourceRoot, originalDaemonTemplate), 65536)).bytes;
  const copied = (await regular(join(root, originalDaemonTemplate), 65536)).bytes;
  if (!original.equals(copied)) fail('FIRST_INSTALL_TEMPLATE_INVALID');
  const rendered = renderFirstInstallNetworkTemplate(original, networkProfile);
  if (create) await writeNew(join(root, stagedDaemonTemplate), rendered);
  else if (!(await regular(join(root, stagedDaemonTemplate), 65536)).bytes.equals(rendered)) fail('FIRST_INSTALL_TEMPLATE_INVALID');
  return { original: commitment(original), staged: commitment(rendered), path: stagedDaemonTemplate,
    networkProfile, botSource: commitment(bot), originalReference: 'separate-reviewed-source-not-self-comparison' };
}
async function policyBindingEvidence(root, copiedTree, create = false) {
  if (!noOverlap(root, sourceRoot)) fail('FIRST_INSTALL_ORIGINAL_REFERENCE_REQUIRED');
  const original = (await regular(join(sourceRoot, policyBindingPath), 4096)).bytes;
  if (!original.equals(Buffer.from("export const serviceStatusNativePolicyBinding = 'production';\n"))) fail('FIRST_INSTALL_POLICY_BINDING_INVALID');
  const copied = copiedTree.find((file) => file.path === policyBindingPath && file.kind === 'file');
  if (!copied || copied.sha256 !== hash(original) || copied.byteLength !== original.length) fail('FIRST_INSTALL_POLICY_BINDING_INVALID');
  const expected = firstInstallPolicyBindingBytes(), path = join(root, policyBindingPath);
  if (create) {
    const actual = await regular(path, 4096);
    if (!actual.bytes.equals(original) || actual.mode !== copied.mode) fail('FIRST_INSTALL_POLICY_BINDING_INVALID');
    const handle = await open(path, constants.O_WRONLY | constants.O_NOFOLLOW);
    try {
      const before = await handle.stat({ bigint: true });
      if (!before.isFile() || before.nlink !== 1n) fail('FIRST_INSTALL_POLICY_BINDING_INVALID');
      await handle.truncate(0); await handle.writeFile(expected); await handle.chmod(0o444); await handle.sync();
    } finally { await handle.close(); }
  }
  const actual = await regular(path, 4096);
  if (!actual.bytes.equals(expected) || actual.mode !== 0o444) fail('FIRST_INSTALL_POLICY_BINDING_INVALID');
  return { path: policyBindingPath, original: { mode: copied.mode, ...commitment(original) },
    staged: { mode: 0o444, ...commitment(expected) }, selector: 'statically-committed-g004-controller-only' };
}
// Local build evidence, not signing authority. Offline preparation must never
// dlopen the supplied input tree in order to discover its capabilities.
export function checkControllerBuildMeasurement(bytes, addon) {
  const expected = canonicalJsonBytes({
    kind: 'linux-x64-install-controller', addonSha256: hash(addon),
    contractSha256: hashJson(controllerNativeContract),
  });
  if (!expected.equals(bytes)) fail('FIRST_INSTALL_CONTROLLER_PROVENANCE_INVALID');
}

async function controllerMetadata(root, sourceTreeSha256) {
  const read = async (name) => (await regular(join(root, name), 16777216)).bytes;
  const addon = await read('native-control/build/Release/native_control.node');
  const measurement = await regular(join(sourceRoot,
    'native-control/build/Release/native_install_controller.measurement.json'), 1024);
  checkControllerBuildMeasurement(measurement.bytes, addon);
  const bridge = await read('native-control/build/Release/service-status-bridge.node');
  const host = await read('native-control/build/Release/service-status-host');
  for (const bytes of [addon, bridge, host]) inspectFirstInstallElf(bytes);
  const packageBytes = await read('native-control/package.json');
  const pkg = parseStrictJsonBytes(packageBytes);
  const nativeBytes = canonicalJsonBytes({ ...controllerNativeContract, package: pkg.name, version: pkg.version,
    platform: 'linux', arch: 'x64', addon: 'native_control.node', sha256: hash(addon) });
  const canonicalKey = generateKeyPairSync('ed25519'), statusKey = generateKeyPairSync('ed25519');
  const publicDer = canonicalKey.publicKey.export({ format: 'der', type: 'spki' });
  const statusDer = statusKey.publicKey.export({ format: 'der', type: 'spki' });
  if (publicDer.equals(statusDer)) fail('FIRST_INSTALL_CONTROLLER_PROVENANCE_INVALID');
  const keyId = `g004-controller-${hash(publicDer).slice(0, 16)}`, statusId = `g004-status-${hash(statusDer).slice(0, 16)}`;
  const policyBytes = canonicalJsonBytes({ schemaVersion: 1, purpose: 'gjc.first-install.controller-native-policy/v1',
    authorizedPurpose: CONTROLLER_NATIVE_PURPOSE, platform: 'linux', architecture: 'x64', sourceTreeSha256,
    keys: [{ keyId, algorithm: 'ed25519', publicKeySpki: publicDer.toString('base64') }] });
  const signature = { schemaVersion: 1, purpose: CONTROLLER_NATIVE_PURPOSE, platform: 'linux', architecture: 'x64',
    keyId, algorithm: 'ed25519', signature: '' };
  signature.signature = sign(null, controllerNativeSignaturePreimage(nativeBytes, policyBytes, signature), canonicalKey.privateKey).toString('base64');
  const signatureBytes = canonicalJsonBytes(signature);
  verifyControllerNativeBuildManifest({ manifestBytes: nativeBytes, policyBytes, signatureBytes, packageBytes, addonBytes: addon });
  const statusBytes = encodeServiceStatusNativeMetadata({ architecture: 'x64', bridgeBytes: bridge, hostBytes: host });
  const status = parseServiceStatusNativeManifest(statusBytes);
  const statusPolicyBytes = canonicalJsonBytes({ schemaVersion: 1, purpose: 'gjc.service-status.private-native-policy/v1',
    authorizedPurpose: status.purpose, package: status.package, packageVersion: status.packageVersion, platform: 'linux', architectures: ['x64'],
    artifacts: status.artifacts.map(({ size, sha256, ...identity }) => identity),
    keys: [{ keyId: statusId, algorithm: 'ed25519', publicKeySpki: statusDer.toString('base64') }] });
  const statusSignature = { schemaVersion: 1, purpose: status.purpose, keyId: statusId, algorithm: 'ed25519', signature: Buffer.alloc(64).toString('base64') };
  statusSignature.signature = sign(null, serviceStatusNativeSignaturePreimage(statusBytes, statusPolicyBytes, statusSignature), statusKey.privateKey).toString('base64');
  const statusSignatureBytes = canonicalJsonBytes(statusSignature);
  verifyServiceStatusNativeMetadata(statusBytes, statusPolicyBytes, statusSignatureBytes);
  for (const [name, bytes] of [[controllerPolicy, policyBytes], [controllerManifest, nativeBytes], [`${controllerManifest}.sig`, signatureBytes],
    [privatePolicy, statusPolicyBytes], [privateManifest, statusBytes], [`${privateManifest}.sig`, statusSignatureBytes]]) await writeNew(join(root, name), bytes);
  return { canonicalPolicy: commitment(policyBytes), privatePolicy: commitment(statusPolicyBytes) };
}
async function verifyControllerMetadata(root, sourceTreeSha256) {
  const read = async (name) => (await regular(join(root, name), 16777216)).bytes;
  const canonical = verifyControllerNativeBuildManifest({ manifestBytes: await read(controllerManifest), policyBytes: await read(controllerPolicy),
    signatureBytes: await read(`${controllerManifest}.sig`), packageBytes: await read('native-control/package.json'),
    addonBytes: await read('native-control/build/Release/native_control.node') });
  if (canonical.sourceTreeSha256 !== sourceTreeSha256) fail('FIRST_INSTALL_CONTROLLER_PROVENANCE_INVALID');
  const status = verifyServiceStatusNativeMetadata(await read(privateManifest), await read(privatePolicy), await read(`${privateManifest}.sig`));
  for (const [index, name] of ['service-status-bridge.node', 'service-status-host'].entries()) {
    const bytes = await read(`native-control/build/Release/${name}`), expected = status.manifest.artifacts[index];
    if (bytes.length !== expected.size || hash(bytes) !== expected.sha256) fail('FIRST_INSTALL_CONTROLLER_PROVENANCE_INVALID');
  }
  if (status.spkiSha256 === canonical.signingKeyFingerprint) fail('FIRST_INSTALL_CONTROLLER_PROVENANCE_INVALID');
  return { canonicalPolicy: commitment(await read(controllerPolicy)), privatePolicy: commitment(await read(privatePolicy)) };
}
async function measuredStatusProjection(roots, specification, projection, measured) {
  const { loadPathAssertions, ...graph } = specification.inventory;
  validateFirstInstallGraph({ ...graph, objects: measured }, specification.entrypoints);
  const { loadPathAssertions: projectedAssertions, ...projectedGraph } = projection;
  const byId = new Map(measured.map((object) => [object.id, object]));
  return verifyControllerInventoryStaging({ stagingDirectory: roots.controller, systemStagingDirectory: roots.system,
    inventoryBytes: canonicalJsonBytes({ ...projectedGraph, objects: projection.objects.map((object) => byId.get(object.id)) }, jsonLimits),
    specificationBytes: canonicalJsonBytes(projection, jsonLimits) });
}

export async function prepareFirstInstallCandidate({ output, inputs }) {
  checkFirstInstallOfflineIdentity();
  loadEcmaParser();
  const inputBytes = (await regular(inputs, jsonLimits.maxBytes)).bytes;
  const input = exact(parseStrictJsonBytes(inputBytes, jsonLimits), ['schemaVersion', 'kind', 'sourceCommit', 'reviewedTreeSha256',
    'controllerRoot', 'systemRoot', 'releaseDirectory', 'loadSpecification', 'subjects']);
  if (input.schemaVersion !== 1 || input.kind !== 'gjc-first-install-offline-inputs' || !/^[a-f0-9]{40}$/.test(input.sourceCommit) ||
      !/^[a-f0-9]{64}$/.test(input.reviewedTreeSha256)) fail('FIRST_INSTALL_INPUT_INVALID');
  const specificationBytes = (await regular(input.loadSpecification, jsonLimits.maxBytes)).bytes;
  const specification = parseFirstInstallLoadSpecification(specificationBytes);
  if (specification.inventory.controllerRelease.sourceCommit !== input.sourceCommit) fail('FIRST_INSTALL_REVIEWED_TREE_MISMATCH');
  for (const path of [input.controllerRoot, input.systemRoot, input.releaseDirectory]) await directory(path);
  if (!noOverlap(input.controllerRoot, input.systemRoot) || !noOverlap(input.controllerRoot, input.releaseDirectory) ||
      !noOverlap(input.systemRoot, input.releaseDirectory)) fail('FIRST_INSTALL_PATH_INVALID');
  const parent = await realpath(dirname(output));
  if (!isAbsolute(output) || resolve(output) !== output || parent !== dirname(output) ||
      ![input.controllerRoot, input.systemRoot, input.releaseDirectory, sourceRoot].every((path) => noOverlap(path, output))) fail('FIRST_INSTALL_PATH_INVALID');
  await directory(parent, true);
  await absent(output);
  const aliases = (root) => specification.aliases.filter((alias) => alias.root === root).map(({ path, target }) => ({ path, target }));
  const before = await inventoryFirstInstallTree(input.controllerRoot, aliases('controller'));
  if (hashJson(before) !== input.reviewedTreeSha256) fail('FIRST_INSTALL_REVIEWED_TREE_MISMATCH');
  checkControllerAccess(before);
  await checkInstallSlot(input.controllerRoot, before);
  const subject = subjects(input.subjects, await networkProfileOf(input.controllerRoot));
  // These two inputs are rewritten in the private copy, then pinned to 0444.
  for (const path of [policyBindingPath, platformBindingPath]) {
    if (!before.some((file) => file.path === path && file.kind === 'file' && file.mode === 0o644)) {
      fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['controller-binding-input-mode']);
    }
  }
  if (before.some((file) => [generated, specificationPath, controllerPolicy, controllerManifest, `${controllerManifest}.sig`,
    privatePolicy, privateManifest, `${privateManifest}.sig`, stagedDaemonTemplate].includes(file.path) || file.path.startsWith('application/'))) fail('FIRST_INSTALL_CANDIDATE_NOT_FRESH');
  await protectProductionTrust(input.controllerRoot);
  await mkdir(output, { mode: 0o700 });
  await chmod(output, 0o700);
  const roots = { controller: join(output, 'controller'), system: join(output, 'system') };
  await makeDirectory(roots.controller); await makeDirectory(roots.system);
  // Keep the new copy private and writable until all generated children exist.
  const copied = await measureTree(input.controllerRoot, aliases('controller'), roots.controller);
  if (hashJson(copied) !== input.reviewedTreeSha256) fail('FIRST_INSTALL_REVIEWED_TREE_MISMATCH');
  await inventoryFirstInstallTree(input.systemRoot, aliases('system'), roots.system);
  const releaseDirectory = join(output, 'release'); await makeDirectory(releaseDirectory);
  for (const name of Object.values({ a: FIRST_INSTALL_FIXED.manifestName, b: FIRST_INSTALL_FIXED.archiveName })) await copyStream(join(input.releaseDirectory, name), join(releaseDirectory, name));
  await copyStream(join(input.releaseDirectory, FIRST_INSTALL_FIXED.signatureName), join(output, FIRST_INSTALL_FIXED.signatureName));
  // Reuse the maintained production archive/package/SDK/native closure contract.
  await verifyLinuxFirstInstallRelease({ candidateDirectory: releaseDirectory });
  // Preserve the maintained verifier's strict two-file candidate directory.
  const release = await releaseEvidence(releaseDirectory, join(output, FIRST_INSTALL_FIXED.signatureName));
  const template = await templateEvidence(roots.controller, true);
  if (template.networkProfile !== subject.networkProfile) fail('FIRST_INSTALL_TEMPLATE_INVALID');
  const policyBinding = await policyBindingEvidence(roots.controller, copied, true);
  const platformBinding = await bindFirstInstallPlatformSlot({ originalRoot: sourceRoot, stagingRoot: roots.controller, copiedTree: copied, create: true });
  const policy = await controllerMetadata(roots.controller, input.reviewedTreeSha256);
  const projection = maintainedSpecification(specification.inventory);
  await writeNew(join(roots.controller, specificationPath), canonicalJsonBytes(projection, jsonLimits));
  await writeNew(join(output, 'load-specification.json'), specificationBytes);
  let inventory;
  try {
    const measured = [];
    for (const object of specification.inventory.objects) {
      const bytes = (await regular(join(roots[object.root], object.path))).bytes;
      measured.push({ ...object, ...commitment(bytes) });
    }
    inventory = await measuredStatusProjection(roots, specification, projection, measured);
    await writeNew(join(roots.controller, generated), Buffer.from(renderControllerInventoryModule(inventory)));
  } catch (error) {
    if (error?.cleanupUncertain) fail('FIRST_INSTALL_PREPARATION_FAILED');
    fail('FIRST_INSTALL_CLOSURE_INCOMPLETE', ['declared-inventory-route']);
  }
  await finishCopiedDirectories(roots.controller, copied);
  const tree = { controller: await inventoryFirstInstallTree(roots.controller, aliases('controller')),
    system: await inventoryFirstInstallTree(roots.system, aliases('system')) };
  await checkInstallSlot(roots.controller, tree.controller);
  if (hashJson(await verifyControllerMetadata(roots.controller, input.reviewedTreeSha256)) !== hashJson(policy)) fail('FIRST_INSTALL_CONTROLLER_PROVENANCE_INVALID');
  const closure = await verifyFirstInstallDeclaredLoads(roots, specification, tree);
  const receipt = { schemaVersion: 1, kind: 'gjc-first-install-unapproved-candidate', approved: false,
    evidenceProfile: 'linux-package-v3',
    fixed: FIRST_INSTALL_FIXED, sourceCommit: input.sourceCommit, reviewedTreeSha256: input.reviewedTreeSha256,
    declaredRoots,
    copiedTree: copied, tree, loadSpecificationSha256: hash(specificationBytes),
    inventoryWrapperSha256: hash(Buffer.from(renderControllerInventoryModule(inventory))), policies: policy, template, policyBinding, platformBinding,
    release: { applicationFingerprint: release.applicationFingerprint, archiveSha256: release.archiveSha256,
      treeFingerprint: release.treeFingerprint, bundledNativeManifest: release.bundledNativeManifest },
    subjects: subject, effects: effects(subject), closure,
    externalInputsRequired };
  const commitmentSha256 = hashJson(receipt);
  await writeNew(join(output, 'candidate.json'), canonicalJsonBytes(receipt, jsonLimits));
  await writeNew(join(output, 'commitment.json'), canonicalJsonBytes({ schemaVersion: 1, kind: 'unapproved-integrity-commitment', approved: false, sha256: commitmentSha256 }));
  return { ...receipt, commitmentSha256, copySha256: await firstInstallCopySha256(output) };
}
export async function inspectFirstInstallCandidate({ candidate }) {
  checkFirstInstallOfflineIdentity(); await directory(candidate, true);
  loadEcmaParser();
  const top = (await readdir(candidate)).sort(utf8Compare);
  if (hashJson(top) !== hashJson(['candidate.json', 'commitment.json', 'controller', FIRST_INSTALL_FIXED.signatureName,
    'load-specification.json', 'release', 'system'].sort(utf8Compare))) fail('FIRST_INSTALL_CANDIDATE_MISMATCH');
  const receiptBytes = (await regular(join(candidate, 'candidate.json'), jsonLimits.maxBytes)).bytes;
  const receipt = exact(parseCanonicalJsonBytes(receiptBytes, jsonLimits), ['schemaVersion', 'kind', 'approved', 'fixed', 'evidenceProfile',
    'sourceCommit', 'reviewedTreeSha256', 'declaredRoots', 'copiedTree', 'tree', 'loadSpecificationSha256',
    'inventoryWrapperSha256', 'policies', 'template', 'policyBinding', 'platformBinding', 'release', 'subjects', 'effects', 'closure', 'externalInputsRequired']);
  const commitmentRecord = exact(parseCanonicalJsonBytes((await regular(join(candidate, 'commitment.json'), 4096)).bytes), ['schemaVersion', 'kind', 'approved', 'sha256']);
  if (receipt.schemaVersion !== 1 || receipt.kind !== 'gjc-first-install-unapproved-candidate' || receipt.approved !== false ||
      receipt.evidenceProfile !== 'linux-package-v3' ||
      !/^[a-f0-9]{40}$/.test(receipt.sourceCommit) || !/^[a-f0-9]{64}$/.test(receipt.reviewedTreeSha256) ||
      hashJson(receipt.declaredRoots) !== hashJson(declaredRoots) ||
      hashJson(receipt.externalInputsRequired) !== hashJson(externalInputsRequired) || hashJson(receipt.fixed) !== hashJson(FIRST_INSTALL_FIXED) ||
      commitmentRecord.kind !== 'unapproved-integrity-commitment' || commitmentRecord.approved !== false || commitmentRecord.sha256 !== hash(receiptBytes)) fail('FIRST_INSTALL_CANDIDATE_MISMATCH');
  const specificationBytes = (await regular(join(candidate, 'load-specification.json'), jsonLimits.maxBytes)).bytes;
  if (hash(specificationBytes) !== receipt.loadSpecificationSha256) fail('FIRST_INSTALL_CANDIDATE_MISMATCH');
  const specification = parseFirstInstallLoadSpecification(specificationBytes);
  if (specification.inventory.controllerRelease.sourceCommit !== receipt.sourceCommit) fail('FIRST_INSTALL_CANDIDATE_MISMATCH');
  const roots = { controller: join(candidate, 'controller'), system: join(candidate, 'system') };
  const tree = {};
  for (const root of ['controller', 'system']) {
    tree[root] = await inventoryFirstInstallTree(roots[root], specification.aliases.filter((alias) => alias.root === root));
    if (hashJson(tree[root]) !== hashJson(receipt.tree[root])) fail('FIRST_INSTALL_CANDIDATE_MISMATCH');
  }
  if (hashJson(receipt.copiedTree) !== receipt.reviewedTreeSha256 || receipt.copiedTree.some((file) =>
    ![policyBindingPath, platformBindingPath].includes(file.path) && !tree.controller.some((actual) => hashJson(actual) === hashJson(file)))) fail('FIRST_INSTALL_REVIEWED_TREE_MISMATCH');
  await checkInstallSlot(roots.controller, tree.controller);
  await protectProductionTrust(roots.controller);
  if (hashJson(await policyBindingEvidence(roots.controller, receipt.copiedTree)) !== hashJson(receipt.policyBinding)) fail('FIRST_INSTALL_POLICY_BINDING_INVALID');
  if (hashJson(await bindFirstInstallPlatformSlot({ originalRoot: sourceRoot, stagingRoot: roots.controller, copiedTree: receipt.copiedTree })) !== hashJson(receipt.platformBinding)) {
    fail('FIRST_INSTALL_PLATFORM_BINDING_INVALID');
  }
  if (hashJson(await templateEvidence(roots.controller)) !== hashJson(receipt.template)) fail('FIRST_INSTALL_TEMPLATE_INVALID');
  if (hashJson(await verifyControllerMetadata(roots.controller, receipt.reviewedTreeSha256)) !== hashJson(receipt.policies)) fail('FIRST_INSTALL_CANDIDATE_MISMATCH');
  await verifyLinuxFirstInstallRelease({ candidateDirectory: join(candidate, 'release') });
  const release = await releaseEvidence(join(candidate, 'release'), join(candidate, FIRST_INSTALL_FIXED.signatureName));
  if (release.applicationFingerprint !== receipt.release.applicationFingerprint || release.archiveSha256 !== receipt.release.archiveSha256 ||
      release.treeFingerprint !== receipt.release.treeFingerprint || release.bundledNativeManifest !== receipt.release.bundledNativeManifest) fail('FIRST_INSTALL_CANDIDATE_MISMATCH');
  const inventoryBytes = (await regular(join(roots.controller, generated), 24 * 1024 * 1024)).bytes;
  if (hash(inventoryBytes) !== receipt.inventoryWrapperSha256) fail('FIRST_INSTALL_CANDIDATE_MISMATCH');
  const measured = specification.inventory.objects.map((object) => {
    const file = tree[object.root].find((entry) => entry.path === object.path);
    if (!file || file.kind !== 'file') fail('FIRST_INSTALL_CANDIDATE_MISMATCH');
    return { ...object, byteLength: file.byteLength, sha256: file.sha256 };
  });
  const projection = maintainedSpecification(specification.inventory);
  const inventory = await measuredStatusProjection(roots, specification, projection, measured);
  if (!inventoryBytes.equals(Buffer.from(renderControllerInventoryModule(inventory)))) fail('FIRST_INSTALL_CANDIDATE_MISMATCH');
  const closure = await verifyFirstInstallDeclaredLoads(roots, specification, tree);
  const subject = subjects(Object.fromEntries(['hostId', 'roles', 'managementGid', 'peerUid'].map((key) => [key, receipt.subjects[key]])),
    receipt.template.networkProfile);
  if (hashJson(subject) !== hashJson(receipt.subjects) || hashJson(effects(subject)) !== hashJson(receipt.effects) || hashJson(closure) !== hashJson(receipt.closure)) fail('FIRST_INSTALL_CANDIDATE_MISMATCH');
  return { ...receipt, commitmentSha256: hash(receiptBytes), copySha256: await firstInstallCopySha256(candidate) };
}
