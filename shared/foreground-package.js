import { createHash, createPublicKey } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import { lstat, open, opendir, realpath } from "node:fs/promises";
import { basename, dirname, isAbsolute, join, parse, resolve, sep } from "node:path";
import {
  DEPLOYMENT_ENVELOPE_LIMITS,
  buildBundleInventory,
  bundleTreeFingerprint,
  validateBundleInventory,
} from "./deployment-envelope.js";
import {
  assertStrictText,
  canonicalJsonBytes,
  isHex64,
  parseCanonicalJsonBytes,
  parseStrictJsonBytes,
  utf8Compare,
} from "./strict-json.js";

export const FOREGROUND_INVENTORY_PATH = "bundle-files.json";
export const FOREGROUND_MANIFEST_PATH = "foreground-manifest.json";
export const FOREGROUND_NATIVE_PATHS = Object.freeze({
  package: "resources/native-control/package.json",
  addon: "resources/native-control/build/Release/native_control.node",
  manifest: "resources/native-control/build/Release/native-control.manifest.json",
  signature: "resources/native-control/build/Release/native-control.manifest.json.sig",
  trust: "resources/native-control/release-keys/trusted.json",
});
export const FOREGROUND_PACKAGE_LIMITS = Object.freeze({
  inventoryBytes: DEPLOYMENT_ENVELOPE_LIMITS.inventoryBytes,
  manifestBytes: DEPLOYMENT_ENVELOPE_LIMITS.manifestBytes,
  descriptorBytes: DEPLOYMENT_ENVELOPE_LIMITS.manifestBytes,
  // The deployment tree validator also reserves the manifest and role EXE.
  payloadEntries: DEPLOYMENT_ENVELOPE_LIMITS.payloadEntries - 2,
  directoryEntries: DEPLOYMENT_ENVELOPE_LIMITS.payloadEntries,
  payloadBytes: DEPLOYMENT_ENVELOPE_LIMITS.unpackedPayloadBytes,
  fileBytes: DEPLOYMENT_ENVELOPE_LIMITS.unpackedPayloadBytes,
  executableBytes: DEPLOYMENT_ENVELOPE_LIMITS.archiveBytes,
  pathBytes: DEPLOYMENT_ENVELOPE_LIMITS.pathBytes,
  trustBytes: 64 * 1024,
  trustKeys: 32,
  publicKeyBytes: 16 * 1024,
});

// These are prerequisites, NOT attestations made by the JavaScript checks below.
// In particular, lstat/realpath cannot enumerate Windows ADS or all reparse tags,
// prove DACL/ancestor protection, or bind the running image to a prelaunch receipt.
export const FOREGROUND_EXTERNAL_PREREQUISITES = Object.freeze([
  "independent protected receipt admits the actual EXE digest and identity before launch",
  "administrator/SYSTEM-controlled package and replaceable ancestors remain protected through load",
  "native Windows admission excludes all reparse points and alternate data streams",
]);

const INVENTORY_JSON_LIMITS = Object.freeze({ maxBytes: FOREGROUND_PACKAGE_LIMITS.inventoryBytes, maxDepth: 16, maxNodes: 600_032 });
const METADATA_JSON_LIMITS = Object.freeze({ maxBytes: FOREGROUND_PACKAGE_LIMITS.manifestBytes, maxDepth: 32, maxNodes: 10_000 });
const TRUST_JSON_LIMITS = Object.freeze({ maxBytes: FOREGROUND_PACKAGE_LIMITS.trustBytes, maxDepth: 8, maxNodes: 512 });
const TARGET = Object.freeze({ platform: "win32", architecture: "x64" });
const IDENTITY_KEYS = ["role", "buildId", "target", "source", "lock", "compiler", "native", "sdk", "inventory"];
const MANIFEST_KEYS = ["schemaVersion", "kind", ...IDENTITY_KEYS];
const DESCRIPTOR_KEYS = [...MANIFEST_KEYS, "manifest"];
const INVENTORY_BINDING_KEYS = ["path", "size", "sha256", "payloadEntryCount", "unpackedPayloadBytes", "treeFingerprint"];
const ENTRY_KEYS = ["path", "size", "sha256", "executablePolicy"];
const NATIVE_PATHS = new Set(Object.values(FOREGROUND_NATIVE_PATHS));
const SDK_ROOT = "node_modules/@gajae-code/coding-agent/";
const SDK_REQUIRED_PATHS = Object.freeze([
  `${SDK_ROOT}package.json`,
  "node_modules/@gajae-code/natives/package.json",
  "node_modules/@gajae-code/natives-win32-x64/package.json",
  "node_modules/@gajae-code/natives-win32-x64/native/pi_natives.win32-x64-baseline.node",
]);
const HASH_CHUNK_BYTES = 64 * 1024;

function fail(message) {
  const error = new TypeError(`FOREGROUND_PACKAGE_INVALID: ${message}`);
  error.code = "ERR_FOREGROUND_PACKAGE_INVALID";
  throw error;
}

function record(value, keys, name) {
  if (value === null || typeof value !== "object" || Object.getPrototypeOf(value) !== Object.prototype) fail(name);
  const own = Reflect.ownKeys(value);
  if (own.length !== keys.length || own.some((key) => typeof key !== "string" || !keys.includes(key))) fail(name);
  for (const key of keys) {
    const field = Object.getOwnPropertyDescriptor(value, key);
    if (!field || !field.enumerable || !Object.hasOwn(field, "value")) fail(`${name} data properties`);
  }
  return value;
}

function array(value, maximum, name) {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype || value.length > maximum ||
      Reflect.ownKeys(value).length !== value.length + 1) fail(name);
  for (let index = 0; index < value.length; index += 1) {
    const field = Object.getOwnPropertyDescriptor(value, String(index));
    if (!field || !field.enumerable || !Object.hasOwn(field, "value")) fail(`${name} data elements`);
  }
  return value;
}

function freeze(value) {
  if (value !== null && typeof value === "object") {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value;
}

function text(value, maximum, name) {
  try { assertStrictText(value, name, maximum); } catch { fail(name); }
  if (value.length === 0) fail(name);
  return value;
}

function boundedInteger(value, minimum, maximum, name) {
  if (!Number.isSafeInteger(value) || Object.is(value, -0) || value < minimum || value > maximum) fail(name);
}

function roleName(role) {
  if (role !== "bot" && role !== "daemon") fail("role");
  return `gjc-remote-${role}.exe`;
}

function sha256(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function canonicalBytes(value, limits, name) {
  let bytes;
  try { bytes = canonicalJsonBytes(value, limits); } catch { fail(`${name} canonical JSON`); }
  if (bytes.length > limits.maxBytes) fail(`${name} byte limit`);
  return bytes;
}

function pathRecord(path) {
  return { path, size: 0, sha256: "0".repeat(64), executablePolicy: "forbidden" };
}

function payloadPathAllowed(path, role) {
  return NATIVE_PATHS.has(path) || (role === "daemon" && path.startsWith("node_modules/"));
}

function payloadFileMaximum(path) {
  if (path === FOREGROUND_NATIVE_PATHS.trust) return FOREGROUND_PACKAGE_LIMITS.trustBytes;
  if (path === FOREGROUND_NATIVE_PATHS.signature) return DEPLOYMENT_ENVELOPE_LIMITS.signatureBytes;
  if (path === FOREGROUND_NATIVE_PATHS.package || path === FOREGROUND_NATIVE_PATHS.manifest ||
      path.endsWith("/package.json")) return FOREGROUND_PACKAGE_LIMITS.manifestBytes;
  return FOREGROUND_PACKAGE_LIMITS.fileBytes;
}

function validatePayloadEntry(entry) {
  record(entry, ENTRY_KEYS, "payload entry");
  text(entry.path, FOREGROUND_PACKAGE_LIMITS.pathBytes, "payload path");
  boundedInteger(entry.size, 0, FOREGROUND_PACKAGE_LIMITS.fileBytes, "payload size");
  if (!isHex64(entry.sha256) || entry.executablePolicy !== "forbidden") fail("payload digest/executable policy");
}

function validatePayloadEntries(entries, role) {
  const exe = roleName(role);
  array(entries, FOREGROUND_PACKAGE_LIMITS.payloadEntries, "payload entries");
  for (const entry of entries) validatePayloadEntry(entry);
  // Reuse the deployment Windows path, caseless collision and prefix checks.
  // That helper reserves bundle-files.json itself; add the other two here.
  bundleTreeFingerprint([...entries, pathRecord(FOREGROUND_MANIFEST_PATH), pathRecord(exe)]
    .sort((left, right) => utf8Compare(left.path, right.path)), { platform: "win32" });
  const byPath = new Map(entries.map((entry) => [entry.path, entry]));
  for (const entry of entries) {
    if (!payloadPathAllowed(entry.path, role)) fail("role payload path");
    if (entry.size > payloadFileMaximum(entry.path)) fail("payload metadata size");
  }
  for (const path of NATIVE_PATHS) {
    if (!byPath.has(path) || byPath.get(path).size === 0) fail("required native payload");
  }
  if (role === "daemon") {
    for (const path of SDK_REQUIRED_PATHS) {
      if (!byPath.has(path) || byPath.get(path).size === 0) fail("required SDK payload");
    }
  }
}

export function validateForegroundInventory(inventory, { role } = {}) {
  roleName(role);
  record(inventory, ["schemaVersion", "kind", "payloadEntries", "payloadEntryCount", "unpackedPayloadBytes", "treeFingerprint", "inventoryFingerprint"], "inventory");
  validatePayloadEntries(inventory.payloadEntries, role);
  validateBundleInventory(inventory, { platform: "win32" });
  return inventory;
}

export function buildForegroundInventory({ role, payloadEntries }) {
  roleName(role);
  array(payloadEntries, FOREGROUND_PACKAGE_LIMITS.payloadEntries, "payload entries");
  for (const entry of payloadEntries) validatePayloadEntry(entry);
  const inventory = buildBundleInventory({ payloadEntries }, { platform: "win32" });
  validateForegroundInventory(inventory, { role });
  return freeze(inventory);
}

export function foregroundInventoryBytes(inventory, { role } = {}) {
  validateForegroundInventory(inventory, { role });
  return canonicalBytes(inventory, INVENTORY_JSON_LIMITS, "inventory");
}

function validateKey(key) {
  record(key, ["keyId", "algorithm", "publicKeySpkiDer", "spkiSha256"], "native key pin");
  if (typeof key.keyId !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(key.keyId) ||
      !["ed25519", "p256"].includes(key.algorithm) || !isHex64(key.spkiSha256)) fail("native key identity");
  text(key.publicKeySpkiDer, FOREGROUND_PACKAGE_LIMITS.publicKeyBytes, "native SPKI");
  const der = Buffer.from(key.publicKeySpkiDer, "base64");
  if (der.length === 0 || der.toString("base64") !== key.publicKeySpkiDer || sha256(der) !== key.spkiSha256) fail("native SPKI encoding/digest");
  let publicKey;
  try { publicKey = createPublicKey({ key: der, format: "der", type: "spki" }); } catch { fail("native SPKI key"); }
  if (!publicKey.export({ format: "der", type: "spki" }).equals(der) ||
      (key.algorithm === "ed25519" && publicKey.asymmetricKeyType !== "ed25519") ||
      (key.algorithm === "p256" && (publicKey.asymmetricKeyType !== "ec" || publicKey.asymmetricKeyDetails?.namedCurve !== "prime256v1"))) {
    fail("native key algorithm");
  }
}

function validateKeys(keys) {
  array(keys, FOREGROUND_PACKAGE_LIMITS.trustKeys, "native key pins");
  if (keys.length === 0) fail("empty native production trust");
  let previous = null;
  const identities = new Set();
  for (const key of keys) {
    validateKey(key);
    if (previous !== null && utf8Compare(previous, key.keyId) >= 0) fail("native key ordering/duplicate key ID");
    if (identities.has(key.spkiSha256)) fail("duplicate native SPKI identity");
    previous = key.keyId;
    identities.add(key.spkiSha256);
  }
}

/** Input must be the independently admitted committed production trust store. */
export function buildForegroundNativePins(trustedJsonBytes) {
  const trust = parseStrictJsonBytes(trustedJsonBytes, TRUST_JSON_LIMITS, { allowedValueControlCodes: new Set([10, 13]) });
  record(trust, ["version", "keys"], "production trust store");
  if (trust.version !== 1) fail("production trust version");
  array(trust.keys, FOREGROUND_PACKAGE_LIMITS.trustKeys, "production trust keys");
  const pins = trust.keys.map((key) => {
    record(key, ["keyId", "algorithm", "publicKeyPem"], "production trust key");
    if (!["ed25519", "p256"].includes(key.algorithm)) fail("unsupported production key algorithm");
    if (typeof key.publicKeyPem !== "string" || Buffer.byteLength(key.publicKeyPem) > FOREGROUND_PACKAGE_LIMITS.publicKeyBytes ||
        !/^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\r?\n?$/.test(key.publicKeyPem)) fail("production public key PEM");
    let publicKey;
    try { publicKey = createPublicKey(key.publicKeyPem); } catch { fail("production public key"); }
    const der = publicKey.export({ format: "der", type: "spki" });
    return { keyId: key.keyId, algorithm: key.algorithm, publicKeySpkiDer: der.toString("base64"), spkiSha256: sha256(der) };
  }).sort((left, right) => utf8Compare(left.keyId, right.keyId));
  validateKeys(pins);
  return freeze(pins);
}

function validateInventoryBinding(binding) {
  record(binding, INVENTORY_BINDING_KEYS, "inventory binding");
  if (binding.path !== FOREGROUND_INVENTORY_PATH || !isHex64(binding.sha256) || !isHex64(binding.treeFingerprint)) fail("inventory binding identity");
  boundedInteger(binding.size, 1, FOREGROUND_PACKAGE_LIMITS.inventoryBytes, "inventory binding size");
  boundedInteger(binding.payloadEntryCount, NATIVE_PATHS.size, FOREGROUND_PACKAGE_LIMITS.payloadEntries, "inventory binding count");
  boundedInteger(binding.unpackedPayloadBytes, 1, FOREGROUND_PACKAGE_LIMITS.payloadBytes, "inventory binding payload bytes");
}

function inventoryBinding(inventory, role) {
  const bytes = foregroundInventoryBytes(inventory, { role });
  return {
    path: FOREGROUND_INVENTORY_PATH,
    size: bytes.length,
    sha256: sha256(bytes),
    payloadEntryCount: inventory.payloadEntryCount,
    unpackedPayloadBytes: inventory.unpackedPayloadBytes,
    treeFingerprint: inventory.treeFingerprint,
  };
}

function sameCanonical(left, right, name) {
  if (!canonicalBytes(left, METADATA_JSON_LIMITS, name).equals(canonicalBytes(right, METADATA_JSON_LIMITS, name))) fail(name);
}

function validateIdentities(value) {
  roleName(value.role);
  if (typeof value.buildId !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(value.buildId)) fail("build ID");
  record(value.target, ["platform", "architecture"], "target");
  if (value.target.platform !== TARGET.platform || value.target.architecture !== TARGET.architecture) fail("target identity");
  record(value.source, ["commit", "treeOid"], "source identity");
  if (typeof value.source.commit !== "string" || typeof value.source.treeOid !== "string" ||
      !/^[0-9a-f]{40}$/.test(value.source.commit) || !/^[0-9a-f]{40}$/.test(value.source.treeOid)) fail("source Git object IDs");
  record(value.lock, ["sha256"], "lock identity");
  if (!isHex64(value.lock.sha256)) fail("lock digest");
  record(value.compiler, ["name", "version", "sha256"], "compiler identity");
  if (value.compiler.name !== "bun" || value.compiler.version !== "1.4.5" || !isHex64(value.compiler.sha256)) fail("compiler identity");
  record(value.native, ["packageName", "packageVersion", "napiVersion", "contractVersion", "contractRevision", "keys"], "native identity");
  if (value.native.packageName !== "@gjc-remote/native-control" || value.native.packageVersion !== "2.1.0" ||
      value.native.napiVersion !== 8 || value.native.contractVersion !== 5 || value.native.contractRevision !== 3) fail("native contract identity");
  validateKeys(value.native.keys);
  if (value.role === "bot") {
    if (value.sdk !== null) fail("bot must not carry SDK identity");
  } else {
    record(value.sdk, ["packageName", "packageVersion", "closureSha256", "sdkEntryPath", "sessionManagerEntryPath"], "SDK identity");
    if (value.sdk.packageName !== "@gajae-code/coding-agent" || value.sdk.packageVersion !== "0.20.0" || !isHex64(value.sdk.closureSha256)) fail("SDK contract identity");
    const paths = [value.sdk.sdkEntryPath, value.sdk.sessionManagerEntryPath];
    for (const path of paths) {
      if (typeof path !== "string" || !path.startsWith(SDK_ROOT)) fail("SDK public entry path");
    }
    bundleTreeFingerprint(paths.map(pathRecord).sort((left, right) => utf8Compare(left.path, right.path)), { platform: "win32" });
  }
  validateInventoryBinding(value.inventory);
}

export function validateForegroundManifest(manifest, inventory = undefined) {
  record(manifest, MANIFEST_KEYS, "manifest");
  if (manifest.schemaVersion !== 1 || manifest.kind !== "foreground-package-manifest") fail("manifest schema");
  validateIdentities(manifest);
  if (inventory !== undefined) {
    sameCanonical(manifest.inventory, inventoryBinding(inventory, manifest.role), "manifest inventory binding");
    if (manifest.role === "daemon") {
      const paths = new Set(inventory.payloadEntries.map((entry) => entry.path));
      if (!paths.has(manifest.sdk.sdkEntryPath) || !paths.has(manifest.sdk.sessionManagerEntryPath)) fail("SDK entry missing from inventory");
    }
  }
  canonicalBytes(manifest, METADATA_JSON_LIMITS, "manifest");
  return manifest;
}

export function buildForegroundManifest(fields, inventory) {
  record(fields, ["role", "buildId", "source", "lock", "compiler", "native", "sdk"], "manifest fields");
  const manifest = {
    schemaVersion: 1,
    kind: "foreground-package-manifest",
    ...fields,
    target: { ...TARGET },
    inventory: inventoryBinding(inventory, fields.role),
  };
  validateForegroundManifest(manifest, inventory);
  return freeze(parseCanonicalJsonBytes(canonicalBytes(manifest, METADATA_JSON_LIMITS, "manifest"), METADATA_JSON_LIMITS));
}

export function foregroundManifestBytes(manifest, inventory = undefined) {
  validateForegroundManifest(manifest, inventory);
  return canonicalBytes(manifest, METADATA_JSON_LIMITS, "manifest");
}

export function validateForegroundDescriptor(descriptor) {
  record(descriptor, DESCRIPTOR_KEYS, "embedded descriptor");
  if (descriptor.schemaVersion !== 1 || descriptor.kind !== "foreground-package-descriptor") fail("descriptor schema");
  validateIdentities(descriptor);
  record(descriptor.manifest, ["path", "size", "sha256"], "manifest binding");
  if (descriptor.manifest.path !== FOREGROUND_MANIFEST_PATH || !isHex64(descriptor.manifest.sha256)) fail("manifest binding identity");
  boundedInteger(descriptor.manifest.size, 1, FOREGROUND_PACKAGE_LIMITS.manifestBytes, "manifest binding size");
  canonicalBytes(descriptor, METADATA_JSON_LIMITS, "descriptor");
  return descriptor;
}

export function buildForegroundDescriptor(manifest, inventory) {
  const manifestBytes = foregroundManifestBytes(manifest, inventory);
  const descriptor = {
    ...manifest,
    kind: "foreground-package-descriptor",
    manifest: { path: FOREGROUND_MANIFEST_PATH, size: manifestBytes.length, sha256: sha256(manifestBytes) },
  };
  validateForegroundDescriptor(descriptor);
  return freeze(parseCanonicalJsonBytes(canonicalBytes(descriptor, METADATA_JSON_LIMITS, "descriptor"), METADATA_JSON_LIMITS));
}

export function foregroundDescriptorBytes(descriptor) {
  validateForegroundDescriptor(descriptor);
  return canonicalBytes(descriptor, METADATA_JSON_LIMITS, "descriptor");
}

function localAbsolutePath(value) {
  text(value, FOREGROUND_PACKAGE_LIMITS.pathBytes, "absolute package path");
  if (!isAbsolute(value) || resolve(value) !== value || /^[\\/]{2}/.test(value)) fail("canonical local absolute package path");
  if (process.platform === "win32") {
    if (!/^[A-Za-z]:\\/.test(value) || value.includes("/")) fail("local drive package path");
    const tail = value.slice(parse(value).root.length);
    if (tail) bundleTreeFingerprint([pathRecord(tail.split(sep).join("/"))], { platform: "win32" });
  }
  return value;
}

function samePath(left, right) {
  return process.platform === "win32" ? left.toLowerCase() === right.toLowerCase() : left === right;
}

function sameFacts(left, right) {
  return ["dev", "ino", "mode", "size", "nlink", "mtimeNs", "ctimeNs"].every((key) => left[key] === right[key]);
}

async function objectFacts(path, kind) {
  const facts = await lstat(path, { bigint: true });
  if (!["dev", "ino", "mode", "size", "nlink", "mtimeNs", "ctimeNs"].every((key) => typeof facts[key] === "bigint") ||
      facts.isSymbolicLink() || (kind === "file" ? !facts.isFile() : !facts.isDirectory()) ||
      facts.ino <= 0n || !samePath(await realpath(path), path)) fail(`${kind} no-follow identity`);
  if (kind === "file" && facts.nlink !== 1n) fail("ambiguous hard-linked file");
  return facts;
}

async function admitRoot(packageRoot) {
  localAbsolutePath(packageRoot);
  const ancestors = [];
  let current = packageRoot;
  while (true) {
    // Unrelated siblings may change an ancestor's timestamps/link count.
    ancestors.push([current, await objectFacts(current, "directory"), true]);
    const parent = dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return ancestors;
}

async function observeFile(path, maximum, { expectedSize, expectedSha256, collectBytes = false } = {}) {
  const before = await objectFacts(path, "file");
  if (before.size < 0n || before.size > BigInt(maximum) ||
      (expectedSize !== undefined && before.size !== BigInt(expectedSize))) fail("file size");
  const flags = fsConstants.O_RDONLY | (process.platform === "win32" ? 0 : (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0));
  const handle = await open(path, flags);
  try {
    if (!sameFacts(before, await handle.stat({ bigint: true }))) fail("opened file identity");
    const hash = createHash("sha256");
    const parts = [];
    let total = 0;
    const buffer = Buffer.alloc(HASH_CHUNK_BYTES);
    while (true) {
      // One extra byte detects growth without permitting an unbounded read.
      const length = Math.min(buffer.length, maximum - total + 1);
      const { bytesRead } = await handle.read(buffer, 0, length, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maximum || total > Number(before.size)) fail("file grew during read");
      const bytes = buffer.subarray(0, bytesRead);
      hash.update(bytes);
      if (collectBytes) parts.push(Buffer.from(bytes));
    }
    if (BigInt(total) !== before.size || !sameFacts(before, await handle.stat({ bigint: true })) ||
        !sameFacts(before, await objectFacts(path, "file"))) fail("file changed during read");
    const digest = hash.digest("hex");
    if (expectedSha256 !== undefined && digest !== expectedSha256) fail("file digest");
    return { facts: before, size: total, sha256: digest, bytes: collectBytes ? Buffer.concat(parts, total) : null };
  } finally {
    await handle.close();
  }
}

function directoryPaths(paths) {
  const directories = new Set();
  for (const path of paths) {
    const parts = path.split("/");
    for (let index = 1; index < parts.length; index += 1) directories.add(parts.slice(0, index).join("/"));
  }
  if (directories.size > FOREGROUND_PACKAGE_LIMITS.directoryEntries) fail("directory count");
  return directories;
}

async function checkSnapshots(snapshots) {
  for (const [path, before, identityOnly] of snapshots) {
    const kind = before.isDirectory() ? "directory" : "file";
    const after = await objectFacts(path, kind);
    if (identityOnly ? ["dev", "ino", "mode"].some((key) => before[key] !== after[key]) : !sameFacts(before, after)) {
      fail("package changed during verification");
    }
  }
}

async function walkTree(packageRoot, expectedPaths, visitFile) {
  const expectedDirectories = expectedPaths === null ? null : directoryPaths(expectedPaths);
  const seenFiles = new Set();
  const seenDirectories = new Set();
  const identities = new Set();
  const snapshots = [];
  const remember = (path, facts) => {
    const identity = `${facts.dev}:${facts.ino}`;
    if (identities.has(identity)) fail("duplicate filesystem identity");
    identities.add(identity);
    snapshots.push([path, facts]);
  };
  const walk = async (relative) => {
    const absolute = relative === "" ? packageRoot : join(packageRoot, ...relative.split("/"));
    const before = await objectFacts(absolute, "directory");
    remember(absolute, before);
    const directory = await opendir(absolute);
    for await (const entry of directory) {
      const path = relative ? `${relative}/${entry.name}` : entry.name;
      if (Buffer.byteLength(path) > FOREGROUND_PACKAGE_LIMITS.pathBytes ||
          path.split("/").length > DEPLOYMENT_ENVELOPE_LIMITS.pathSegments || entry.isSymbolicLink()) fail("unsafe tree entry");
      const child = join(packageRoot, ...path.split("/"));
      const facts = await lstat(child, { bigint: true });
      if (facts.isDirectory() && !facts.isSymbolicLink()) {
        if (seenDirectories.has(path) || (expectedDirectories !== null && !expectedDirectories.has(path))) fail("unexpected directory membership");
        seenDirectories.add(path);
        if (seenDirectories.size > FOREGROUND_PACKAGE_LIMITS.directoryEntries) fail("directory count");
        await walk(path);
      } else {
        if (!facts.isFile() || facts.isSymbolicLink()) fail("non-regular tree entry");
        if (seenFiles.has(path) || (expectedPaths !== null && !expectedPaths.has(path))) fail("unexpected file membership");
        seenFiles.add(path);
        if (seenFiles.size > FOREGROUND_PACKAGE_LIMITS.payloadEntries + 3) fail("file count");
        remember(child, await visitFile(path, child));
      }
    }
    if (!sameFacts(before, await objectFacts(absolute, "directory"))) fail("directory changed during scan");
  };
  await walk("");
  if (expectedPaths !== null && seenFiles.size !== expectedPaths.size) fail("missing file membership");
  return { snapshots, seenDirectories };
}

/** Builder-only: collect L, excluding E/I/M, from an explicit staging root. */
export async function collectForegroundPayload({ packageRoot, role }) {
  const exe = roleName(role);
  const ancestors = await admitRoot(packageRoot);
  const reserved = new Set([exe, FOREGROUND_INVENTORY_PATH, FOREGROUND_MANIFEST_PATH]);
  const payloadEntries = [];
  let total = 0;
  const tree = await walkTree(packageRoot, null, async (path, absolute) => {
    if (reserved.has(path)) {
      const facts = await objectFacts(absolute, "file");
      const maximum = path === exe ? FOREGROUND_PACKAGE_LIMITS.executableBytes :
        path === FOREGROUND_INVENTORY_PATH ? FOREGROUND_PACKAGE_LIMITS.inventoryBytes : FOREGROUND_PACKAGE_LIMITS.manifestBytes;
      if (facts.size <= 0n || facts.size > BigInt(maximum)) fail("reserved file size");
      return facts;
    }
    if (!payloadPathAllowed(path, role)) fail("role payload path");
    const observed = await observeFile(absolute, payloadFileMaximum(path));
    total += observed.size;
    if (total > FOREGROUND_PACKAGE_LIMITS.payloadBytes || payloadEntries.length >= FOREGROUND_PACKAGE_LIMITS.payloadEntries) fail("payload bounds");
    payloadEntries.push({ path, size: observed.size, sha256: observed.sha256, executablePolicy: "forbidden" });
    return observed.facts;
  });
  const inventory = buildForegroundInventory({ role, payloadEntries });
  const expectedDirectories = directoryPaths(inventory.payloadEntries.map((entry) => entry.path));
  if (tree.seenDirectories.size !== expectedDirectories.size || [...tree.seenDirectories].some((path) => !expectedDirectories.has(path))) fail("unrepresented directory membership");
  await checkSnapshots([...ancestors, ...tree.snapshots]);
  return inventory;
}

function verifyPhysicalMetadata(metadata, descriptor) {
  const native = parseStrictJsonBytes(metadata.get(FOREGROUND_NATIVE_PATHS.package), METADATA_JSON_LIMITS);
  if (native?.name !== descriptor.native.packageName || native?.version !== descriptor.native.packageVersion ||
      native?.nativeControlContract?.version !== descriptor.native.contractVersion ||
      native?.nativeControlContract?.revision !== descriptor.native.contractRevision ||
      native?.nativeControlContract?.napi !== descriptor.native.napiVersion ||
      !Array.isArray(native?.nativeControlContract?.platforms) || !native.nativeControlContract.platforms.includes("win32-x64")) fail("physical native package identity");
  sameCanonical(buildForegroundNativePins(metadata.get(FOREGROUND_NATIVE_PATHS.trust)), descriptor.native.keys, "physical production trust pins");
  if (descriptor.role === "daemon") {
    const sdk = parseStrictJsonBytes(metadata.get(`${SDK_ROOT}package.json`), METADATA_JSON_LIMITS);
    if (sdk?.name !== descriptor.sdk.packageName || sdk?.version !== descriptor.sdk.packageVersion) fail("physical SDK package identity");
  }
}

/**
 * Builder/test helper ONLY. Paths here must never select runtime resources.
 * This proves bounded payload integrity, not image admission, ACLs, ADS absence,
 * native signatures/loads, or the SDK's semantic locked dependency closure.
 */
export async function verifyForegroundPackageFiles({ descriptor, packageRoot, executablePath }) {
  descriptor = freeze(parseCanonicalJsonBytes(foregroundDescriptorBytes(descriptor), METADATA_JSON_LIMITS));
  const exe = roleName(descriptor.role);
  localAbsolutePath(executablePath);
  localAbsolutePath(packageRoot);
  if (basename(executablePath) !== exe || dirname(executablePath) !== packageRoot) fail("actual role EXE path/root");
  const ancestors = await admitRoot(packageRoot);
  const executableFacts = await objectFacts(executablePath, "file");
  if (executableFacts.size <= 0n || executableFacts.size > BigInt(FOREGROUND_PACKAGE_LIMITS.executableBytes)) fail("EXE size");
  const inventoryFile = await observeFile(join(packageRoot, FOREGROUND_INVENTORY_PATH), FOREGROUND_PACKAGE_LIMITS.inventoryBytes, {
    expectedSize: descriptor.inventory.size, expectedSha256: descriptor.inventory.sha256, collectBytes: true,
  });
  const manifestFile = await observeFile(join(packageRoot, FOREGROUND_MANIFEST_PATH), FOREGROUND_PACKAGE_LIMITS.manifestBytes, {
    expectedSize: descriptor.manifest.size, expectedSha256: descriptor.manifest.sha256, collectBytes: true,
  });
  const inventory = parseCanonicalJsonBytes(inventoryFile.bytes, INVENTORY_JSON_LIMITS);
  const manifest = parseCanonicalJsonBytes(manifestFile.bytes, METADATA_JSON_LIMITS);
  validateForegroundManifest(manifest, inventory);
  sameCanonical(descriptor, buildForegroundDescriptor(manifest, inventory), "embedded descriptor/manifest identities");
  const expected = new Map(inventory.payloadEntries.map((entry) => [entry.path, entry]));
  expected.set(FOREGROUND_INVENTORY_PATH, descriptor.inventory);
  expected.set(FOREGROUND_MANIFEST_PATH, descriptor.manifest);
  expected.set(exe, null);
  const metadata = new Map();
  const metadataPaths = new Set([FOREGROUND_NATIVE_PATHS.package, FOREGROUND_NATIVE_PATHS.trust, `${SDK_ROOT}package.json`]);
  const tree = await walkTree(packageRoot, new Set(expected.keys()), async (path, absolute) => {
    if (path === exe) {
      const facts = await objectFacts(absolute, "file");
      if (facts.size <= 0n || facts.size > BigInt(FOREGROUND_PACKAGE_LIMITS.executableBytes)) fail("EXE size");
      return facts;
    }
    const entry = expected.get(path);
    const collectBytes = metadataPaths.has(path);
    const maximum = path === FOREGROUND_INVENTORY_PATH ? FOREGROUND_PACKAGE_LIMITS.inventoryBytes :
      path === FOREGROUND_MANIFEST_PATH ? FOREGROUND_PACKAGE_LIMITS.manifestBytes : payloadFileMaximum(path);
    const observed = await observeFile(absolute, maximum, { expectedSize: entry.size, expectedSha256: entry.sha256, collectBytes });
    if (collectBytes) metadata.set(path, observed.bytes);
    return observed.facts;
  });
  verifyPhysicalMetadata(metadata, descriptor);
  await checkSnapshots([...ancestors, ...tree.snapshots, [executablePath, executableFacts], [join(packageRoot, FOREGROUND_INVENTORY_PATH), inventoryFile.facts], [join(packageRoot, FOREGROUND_MANIFEST_PATH), manifestFile.facts]]);
  return freeze({ assurance: "payload-integrity-only", role: descriptor.role, buildId: descriptor.buildId, packageRoot, executablePath, descriptor, inventory, manifest, externalPrerequisites: FOREGROUND_EXTERNAL_PREREQUISITES });
}

/** Runtime API: neither cwd, argv nor caller-provided paths select P. */
export async function verifyForegroundPackage(options) {
  record(options, ["descriptor"], "runtime verification options");
  validateForegroundDescriptor(options.descriptor);
  if (process.platform !== "win32" || process.arch !== "x64" || process.versions.bun !== "1.4.5") fail("running Bun/target identity");
  const executablePath = process.execPath;
  if (basename(executablePath) !== roleName(options.descriptor.role)) fail("actual role EXE name");
  return verifyForegroundPackageFiles({ descriptor: options.descriptor, packageRoot: dirname(executablePath), executablePath });
}
