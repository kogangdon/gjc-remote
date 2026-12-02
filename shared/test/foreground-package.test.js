import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { link, mkdir, mkdtemp, readFile, realpath, rename, rm, symlink, truncate, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, sep } from "node:path";
import test from "node:test";
import {
  FOREGROUND_EXTERNAL_PREREQUISITES,
  FOREGROUND_INVENTORY_PATH,
  FOREGROUND_MANIFEST_PATH,
  FOREGROUND_NATIVE_PATHS,
  FOREGROUND_PACKAGE_LIMITS,
  buildForegroundDescriptor,
  buildForegroundInventory,
  buildForegroundManifest,
  buildForegroundNativePins,
  collectForegroundPayload,
  foregroundDescriptorBytes,
  foregroundInventoryBytes,
  foregroundManifestBytes,
  validateForegroundDescriptor,
  validateForegroundInventory,
  validateForegroundManifest,
  verifyForegroundPackage,
  verifyForegroundPackageFiles,
} from "../foreground-package.js";
import { canonicalJsonBytes, parseCanonicalJsonBytes } from "../strict-json.js";

// Public fixture material only. No private key, signature operation, executable
// replacement code, module import, native load, network, or child process here.
const PUBLIC_KEY_PEM = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAKu6vrYbExrjJ/nL5Jwr05PmtYtHF+xNwQYwRZuTP81w=\n-----END PUBLIC KEY-----\n";
const TRUST = { version: 1, keys: [{ keyId: "prod-2026-08-r2", algorithm: "ed25519", publicKeyPem: PUBLIC_KEY_PEM }] };
const SDK_ROOT = "node_modules/@gajae-code/coding-agent/";
const SDK_ENTRY = `${SDK_ROOT}src/sdk/index.ts`;
const SESSION_ENTRY = `${SDK_ROOT}src/session/session-manager.ts`;
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const jsonBytes = (value) => Buffer.from(JSON.stringify(value), "utf8");
const clone = (value) => JSON.parse(JSON.stringify(value));
const entry = (path, bytes) => ({ path, size: bytes.length, sha256: sha256(bytes), executablePolicy: "forbidden" });
const pathAt = (root, path) => join(root, ...path.split("/"));

function fields(role = "bot") {
  return {
    role,
    buildId: "foreground-fixture-1",
    source: { commit: "1".repeat(40), treeOid: "2".repeat(40) },
    lock: { sha256: "3".repeat(64) },
    compiler: { name: "bun", version: "1.4.5", sha256: "4".repeat(64) },
    native: {
      packageName: "@gjc-remote/native-control",
      packageVersion: "2.1.0",
      napiVersion: 8,
      contractVersion: 5,
      contractRevision: 3,
      keys: buildForegroundNativePins(jsonBytes(TRUST)),
    },
    sdk: role === "bot" ? null : {
      packageName: "@gajae-code/coding-agent",
      packageVersion: "0.20.0",
      closureSha256: "5".repeat(64),
      sdkEntryPath: SDK_ENTRY,
      sessionManagerEntryPath: SESSION_ENTRY,
    },
  };
}

function payload(role = "bot") {
  const files = new Map([
    [FOREGROUND_NATIVE_PATHS.package, jsonBytes({
      name: "@gjc-remote/native-control",
      version: "2.1.0",
      nativeControlContract: { version: 5, revision: 3, napi: 8, platforms: ["win32-x64"] },
    })],
    [FOREGROUND_NATIVE_PATHS.trust, jsonBytes(TRUST)],
    [FOREGROUND_NATIVE_PATHS.addon, Buffer.from("inert native addon fixture; not loadable")],
    [FOREGROUND_NATIVE_PATHS.manifest, Buffer.from("inert native manifest fixture; not a signed assertion")],
    [FOREGROUND_NATIVE_PATHS.signature, Buffer.from("inert signature fixture; not a valid signature")],
  ]);
  if (role === "daemon") {
    files.set(`${SDK_ROOT}package.json`, jsonBytes({ name: "@gajae-code/coding-agent", version: "0.20.0" }));
    files.set(SDK_ENTRY, Buffer.from("inert SDK entry fixture; never imported"));
    files.set(SESSION_ENTRY, Buffer.from("inert session entry fixture; never imported"));
    files.set("node_modules/@gajae-code/natives/package.json", jsonBytes({ name: "@gajae-code/natives", version: "0.20.0" }));
    files.set("node_modules/@gajae-code/natives-win32-x64/package.json", jsonBytes({ name: "@gajae-code/natives-win32-x64", version: "0.20.0" }));
    files.set("node_modules/@gajae-code/natives-win32-x64/native/pi_natives.win32-x64-baseline.node", Buffer.from("inert SDK native fixture; not loadable"));
    files.set("node_modules/example/nested/asset.txt", Buffer.from("inert transitive asset"));
    files.set("node_modules/example/empty.txt", Buffer.alloc(0));
  }
  return files;
}

function inventoryFor(role = "bot", files = payload(role)) {
  return buildForegroundInventory({ role, payloadEntries: [...files].map(([path, bytes]) => entry(path, bytes)) });
}

async function put(root, path, bytes) {
  const absolute = pathAt(root, path);
  await mkdir(dirname(absolute), { recursive: true });
  await writeFile(absolute, bytes);
}

async function stage(t, role = "bot", files = payload(role)) {
  const created = await mkdtemp(join(tmpdir(), "gjc-foreground-integrity-"));
  const packageRoot = await realpath(created);
  t.after(() => rm(created, { recursive: true, force: true }));
  for (const [path, bytes] of files) await put(packageRoot, path, bytes);
  return { role, files, packageRoot, executablePath: join(packageRoot, `gjc-remote-${role}.exe`) };
}

async function finalize(staged, manifestFields = fields(staged.role)) {
  const inventory = inventoryFor(staged.role, staged.files);
  const manifest = buildForegroundManifest(manifestFields, inventory);
  const descriptor = buildForegroundDescriptor(manifest, inventory);
  await put(staged.packageRoot, FOREGROUND_INVENTORY_PATH, foregroundInventoryBytes(inventory, { role: staged.role }));
  await put(staged.packageRoot, FOREGROUND_MANIFEST_PATH, foregroundManifestBytes(manifest, inventory));
  await writeFile(staged.executablePath, Buffer.from("inert EXE fixture; never executed"));
  return { ...staged, inventory, manifest, descriptor };
}

async function fixture(t, role = "bot", files = payload(role), manifestFields = fields(role)) {
  return finalize(await stage(t, role, files), manifestFields);
}

async function verify(candidate, descriptor = candidate.descriptor) {
  return verifyForegroundPackageFiles({ descriptor, packageRoot: candidate.packageRoot, executablePath: candidate.executablePath });
}

test("canonical payload -> inventory -> manifest -> descriptor generation is deterministic and acyclic", () => {
  const files = payload();
  const original = inventoryFor("bot", files);
  const reverse = buildForegroundInventory({ role: "bot", payloadEntries: [...files].reverse().map(([path, bytes]) => entry(path, bytes)) });
  const inventoryBytes = foregroundInventoryBytes(original, { role: "bot" });
  assert.deepEqual(inventoryBytes, foregroundInventoryBytes(reverse, { role: "bot" }));
  assert.equal(validateForegroundInventory(original, { role: "bot" }), original);
  const manifest = buildForegroundManifest(fields(), original);
  const descriptor = buildForegroundDescriptor(manifest, original);
  const manifestBytes = foregroundManifestBytes(manifest, original);
  assert.equal(validateForegroundManifest(manifest, original), manifest);
  assert.equal(validateForegroundDescriptor(descriptor), descriptor);
  assert.deepEqual(parseCanonicalJsonBytes(inventoryBytes), original);
  assert.deepEqual(parseCanonicalJsonBytes(manifestBytes), manifest);
  assert.deepEqual(parseCanonicalJsonBytes(foregroundDescriptorBytes(descriptor)), descriptor);
  assert.equal(manifest.inventory.sha256, sha256(inventoryBytes));
  assert.equal(manifest.inventory.size, inventoryBytes.length);
  assert.equal(descriptor.inventory.sha256, sha256(inventoryBytes));
  assert.equal(descriptor.manifest.sha256, sha256(manifestBytes));
  assert.equal(descriptor.manifest.size, manifestBytes.length);
  assert.deepEqual(original.payloadEntries.map((item) => item.path), [...files.keys()].sort());
  for (const value of [original, manifest, descriptor]) {
    assert.ok(Object.isFrozen(value));
    assert.equal(Object.hasOwn(value, "executableSha256"), false);
  }
  for (const path of [FOREGROUND_INVENTORY_PATH, FOREGROUND_MANIFEST_PATH, "gjc-remote-bot.exe"]) {
    assert.equal(original.payloadEntries.some((item) => item.path === path), false);
  }
  assert.equal(Object.hasOwn(manifest, "manifestFingerprint"), false);
  assert.equal(Object.hasOwn(descriptor, "descriptorSha256"), false);
  const reordered = { ...fields(), source: { treeOid: "2".repeat(40), commit: "1".repeat(40) } };
  assert.deepEqual(foregroundManifestBytes(buildForegroundManifest(reordered, original)), manifestBytes);
  assert.throws(() => { descriptor.source.commit = "f".repeat(40); }, TypeError);
});

test("the full role/build/source/tree/lock/compiler/native/SDK identities are embedded", () => {
  for (const role of ["bot", "daemon"]) {
    const inventory = inventoryFor(role);
    const base = fields(role);
    const descriptor = buildForegroundDescriptor(buildForegroundManifest(base, inventory), inventory);
    const changes = [
      { ...base, buildId: "foreground-fixture-2" },
      { ...base, source: { ...base.source, commit: "a".repeat(40) } },
      { ...base, source: { ...base.source, treeOid: "b".repeat(40) } },
      { ...base, lock: { sha256: "c".repeat(64) } },
      { ...base, compiler: { ...base.compiler, sha256: "d".repeat(64) } },
      { ...base, native: { ...base.native, keys: [{ ...base.native.keys[0], keyId: "prod-rotation" }] } },
    ];
    if (role === "daemon") changes.push({ ...base, sdk: { ...base.sdk, closureSha256: "e".repeat(64) } });
    for (const change of changes) {
      const other = buildForegroundDescriptor(buildForegroundManifest(change, inventory), inventory);
      assert.notEqual(other.manifest.sha256, descriptor.manifest.sha256);
      assert.notDeepEqual(foregroundDescriptorBytes(other), foregroundDescriptorBytes(descriptor));
    }
    assert.equal(descriptor.role, role);
    assert.deepEqual(descriptor.source, base.source);
    assert.deepEqual(descriptor.lock, base.lock);
    assert.deepEqual(descriptor.compiler, base.compiler);
    assert.deepEqual(descriptor.native, base.native);
    assert.deepEqual(descriptor.sdk, base.sdk);
  }
});

test("invalid, missing, extra, and accessor identities cannot weaken the descriptor", () => {
  const inventory = inventoryFor();
  const descriptor = buildForegroundDescriptor(buildForegroundManifest(fields(), inventory), inventory);
  const mutations = [
    (value) => { value.role = "service"; },
    (value) => { value.buildId = "../build"; },
    (value) => { value.target.architecture = "arm64"; },
    (value) => { value.target.platform = "linux"; },
    (value) => { value.source.commit = "a".repeat(64); },
    (value) => { value.source.treeOid = "A".repeat(40); },
    (value) => { value.lock.sha256 = "0".repeat(63); },
    (value) => { value.compiler.name = "node"; },
    (value) => { value.compiler.version = "1.4.4"; },
    (value) => { value.compiler.sha256 = "G".repeat(64); },
    (value) => { value.native.napiVersion = 7; },
    (value) => { value.native.packageVersion = "2.0.0"; },
    (value) => { value.native.contractRevision = 2; },
    (value) => { value.native.keys = []; },
    (value) => { value.sdk = fields("daemon").sdk; },
    (value) => { value.inventory.path = "other.json"; },
    (value) => { value.manifest.path = "../foreground-manifest.json"; },
    (value) => { delete value.source.treeOid; },
    (value) => { value.executableSha256 = "f".repeat(64); },
  ];
  for (const mutate of mutations) {
    const value = clone(descriptor);
    mutate(value);
    assert.throws(() => validateForegroundDescriptor(value));
  }
  let getterCalls = 0;
  const withGetter = clone(descriptor);
  Object.defineProperty(withGetter.source, "commit", { enumerable: true, get() { getterCalls += 1; return "1".repeat(40); } });
  assert.throws(() => validateForegroundDescriptor(withGetter), /data properties/);
  const withSymbol = clone(descriptor);
  withSymbol[Symbol("hidden")] = true;
  assert.throws(() => validateForegroundDescriptor(withSymbol));
  assert.equal(getterCalls, 0);
});

test("complete canonical SPKI pins reject empty, duplicate, mismatched and unsupported trust", () => {
  const pins = buildForegroundNativePins(jsonBytes(TRUST));
  const der = Buffer.from(pins[0].publicKeySpkiDer, "base64");
  assert.equal(pins[0].spkiSha256, sha256(der));
  assert.equal(pins[0].publicKeySpkiDer, "MCowBQYDK2VwAyEAKu6vrYbExrjJ/nL5Jwr05PmtYtHF+xNwQYwRZuTP81w=");
  assert.ok(Object.isFrozen(pins[0]));
  for (const trust of [
    { version: 1, keys: [] },
    { version: 2, keys: TRUST.keys },
    { version: 1, keys: [...TRUST.keys, ...TRUST.keys] },
    { version: 1, keys: [TRUST.keys[0], { ...TRUST.keys[0], keyId: "prod-alias" }] },
    { version: 1, keys: [{ ...TRUST.keys[0], algorithm: "p256" }] },
    { version: 1, keys: [{ ...TRUST.keys[0], algorithm: "rsa" }] },
    { version: 1, keys: [{ ...TRUST.keys[0], publicKeyPem: "not a public key" }] },
    { version: 1, keys: TRUST.keys, development: true },
  ]) assert.throws(() => buildForegroundNativePins(jsonBytes(trust)));
  assert.throws(() => buildForegroundNativePins(Buffer.from('{"version":1,"version":1,"keys":[]}')), /duplicate/);
  const inventory = inventoryFor();
  const descriptor = buildForegroundDescriptor(buildForegroundManifest(fields(), inventory), inventory);
  for (const changes of [
    { spkiSha256: "0".repeat(64) },
    { algorithm: "p256" },
    { publicKeySpkiDer: `${pins[0].publicKeySpkiDer}\n` },
    { publicKeySpkiDer: pins[0].publicKeySpkiDer.replace(/=$/, "") },
    { publicKeySpkiDer: Buffer.from("inert non-key bytes").toString("base64"), spkiSha256: sha256(Buffer.from("inert non-key bytes")) },
  ]) {
    const value = clone(descriptor);
    Object.assign(value.native.keys[0], changes);
    assert.throws(() => validateForegroundDescriptor(value));
  }
});

test("inventory rejects Windows aliases, reserved metadata/image paths, traversal and stream syntax", () => {
  const base = inventoryFor("daemon").payloadEntries;
  for (const path of [
    "bundle-files.json", "BUNDLE-FILES.JSON", "bundle-files.json/child",
    "foreground-manifest.json", "FOREGROUND-MANIFEST.JSON/child",
    "gjc-remote-daemon.exe", "GJC-REMOTE-DAEMON.EXE/child",
    "../outside", "/outside", "C:/outside", "\\\\server\\share\\file", "node_modules\\file",
    "node_modules/../outside", "node_modules//asset", "node_modules/./asset",
    "node_modules/.env", "node_modules/.cache/asset", "node_modules/.git/config",
    "node_modules/asset:stream", "node_modules/asset.", "node_modules/asset ",
    "node_modules/CON", "node_modules/COM¹.txt", "node_modules/LPT²", "node_modules/a?b",
    "node_modules/control\u0000", "node_modules/lone\ud800",
    `node_modules/${"x/".repeat(64)}asset`,
    `node_modules/${"x".repeat(FOREGROUND_PACKAGE_LIMITS.pathBytes)}`,
  ]) {
    assert.throws(() => buildForegroundInventory({ role: "daemon", payloadEntries: [...base, entry(path, Buffer.from("inert"))] }), path);
  }
  for (const paths of [
    ["node_modules/I.js", "node_modules/ı.js"],
    ["node_modules/ß.js", "node_modules/ẞ.js"],
    ["node_modules/Dir/a.js", "node_modules/dir/b.js"],
    ["node_modules/a", "node_modules/a/child.js"],
    ["node_modules/a", "node_modules/a-other.js", "node_modules/a/child.js"],
  ]) {
    assert.throws(() => buildForegroundInventory({ role: "daemon", payloadEntries: [...base, ...paths.map((path) => entry(path, Buffer.from("inert")))] }), /collision/);
  }
});

test("inventory enforces finite counts, individual sizes, totals, digests and closed records", () => {
  const base = inventoryFor("daemon").payloadEntries;
  const path = "node_modules/example/boundary.bin";
  const record = entry(path, Buffer.alloc(0));
  const zero = buildForegroundInventory({ role: "daemon", payloadEntries: [...base, record] });
  assert.equal(zero.payloadEntries.find((item) => item.path === path).size, 0);
  for (const changes of [
    { size: -0 }, { size: -1 }, { size: 0.5 }, { size: NaN }, { size: Infinity },
    { size: FOREGROUND_PACKAGE_LIMITS.fileBytes + 1 },
    { sha256: "A".repeat(64) }, { sha256: "f".repeat(63) },
    { executablePolicy: "required" }, { extra: true },
  ]) assert.throws(() => buildForegroundInventory({ role: "daemon", payloadEntries: [...base, { ...record, ...changes }] }));
  const nativeSize = base.reduce((total, item) => total + item.size, 0);
  assert.doesNotThrow(() => buildForegroundInventory({ role: "daemon", payloadEntries: [...base, { ...record, size: FOREGROUND_PACKAGE_LIMITS.payloadBytes - nativeSize }] }));
  assert.throws(() => buildForegroundInventory({ role: "daemon", payloadEntries: [...base, { ...record, size: FOREGROUND_PACKAGE_LIMITS.payloadBytes - nativeSize + 1 }] }));
  const tooMany = new Array(FOREGROUND_PACKAGE_LIMITS.payloadEntries + 1);
  assert.throws(() => buildForegroundInventory({ role: "daemon", payloadEntries: tooMany }));
  for (const changes of [
    { payloadEntryCount: zero.payloadEntryCount + 1 },
    { unpackedPayloadBytes: zero.unpackedPayloadBytes + 1 },
    { treeFingerprint: "0".repeat(64) },
    { inventoryFingerprint: "0".repeat(64) },
    { payloadEntries: [...zero.payloadEntries].reverse() },
  ]) assert.throws(() => validateForegroundInventory({ ...zero, ...changes }, { role: "daemon" }));
  const metadataTooLarge = base.map((item) => item.path === FOREGROUND_NATIVE_PATHS.trust ? { ...item, size: FOREGROUND_PACKAGE_LIMITS.trustBytes + 1 } : item);
  assert.throws(() => buildForegroundInventory({ role: "daemon", payloadEntries: metadataTooLarge }));
});

test("role packages require their own native closure and daemon-only public SDK files", () => {
  const botFiles = payload();
  for (const path of botFiles.keys()) {
    const missing = new Map(botFiles);
    missing.delete(path);
    assert.throws(() => inventoryFor("bot", missing), /required native/);
  }
  assert.throws(() => buildForegroundInventory({ role: "bot", payloadEntries: inventoryFor("daemon").payloadEntries }), /role payload/);
  assert.throws(() => inventoryFor("daemon", botFiles), /required SDK/);
  const daemonFiles = payload("daemon");
  for (const path of [
    `${SDK_ROOT}package.json`,
    "node_modules/@gajae-code/natives/package.json",
    "node_modules/@gajae-code/natives-win32-x64/package.json",
    "node_modules/@gajae-code/natives-win32-x64/native/pi_natives.win32-x64-baseline.node",
  ]) {
    const missing = new Map(daemonFiles);
    missing.delete(path);
    assert.throws(() => inventoryFor("daemon", missing), /required SDK/);
  }
  const inventory = inventoryFor("daemon");
  for (const sdk of [null, { ...fields("daemon").sdk, packageVersion: "0.20.1" },
    { ...fields("daemon").sdk, sdkEntryPath: `${SDK_ROOT}missing.ts` },
    { ...fields("daemon").sdk, sdkEntryPath: SESSION_ENTRY },
    { ...fields("daemon").sdk, sdkEntryPath: "node_modules/elsewhere/entry.ts" }]) {
    assert.throws(() => buildForegroundManifest({ ...fields("daemon"), sdk }, inventory));
  }
});

for (const role of ["bot", "daemon"]) {
  test(`${role}: staged collection and fixed-root verification read inert bytes without executing them`, async (t) => {
    const staged = await stage(t, role);
    const collected = await collectForegroundPayload({ packageRoot: staged.packageRoot, role });
    assert.deepEqual(collected, inventoryFor(role));
    const candidate = await finalize(staged);
    const report = await verify(candidate);
    assert.equal(report.assurance, "payload-integrity-only");
    assert.equal(report.packageRoot, candidate.packageRoot);
    assert.equal(report.executablePath, candidate.executablePath);
    assert.equal(report.role, role);
    assert.equal(report.buildId, candidate.manifest.buildId);
    assert.deepEqual(report.inventory, collected);
    assert.deepEqual(report.externalPrerequisites, FOREGROUND_EXTERNAL_PREREQUISITES);
    assert.ok(report.externalPrerequisites.some((value) => value.includes("before launch")));
    assert.ok(report.externalPrerequisites.some((value) => value.includes("alternate data streams")));
    assert.ok(report.externalPrerequisites.some((value) => value.includes("ancestors")));
    assert.equal(Object.hasOwn(report, "aclVerified"), false);
    assert.equal(Object.hasOwn(report, "nativeLoaded"), false);
    assert.deepEqual(await collectForegroundPayload({ packageRoot: candidate.packageRoot, role }), collected);
  });
}

test("every package member is required, including the image and both metadata files", async (t) => {
  const candidate = await fixture(t);
  for (const path of [...candidate.files.keys(), FOREGROUND_INVENTORY_PATH, FOREGROUND_MANIFEST_PATH, "gjc-remote-bot.exe"]) {
    const absolute = pathAt(candidate.packageRoot, path);
    const bytes = await readFile(absolute);
    await rm(absolute);
    await assert.rejects(verify(candidate), undefined, path);
    await writeFile(absolute, bytes);
  }
  assert.equal((await verify(candidate)).assurance, "payload-integrity-only");
});

test("same-size payload edits and truncation refuse against the embedded inventory", async (t) => {
  const candidate = await fixture(t);
  for (const path of candidate.files.keys()) {
    const absolute = pathAt(candidate.packageRoot, path);
    const bytes = await readFile(absolute);
    const changed = Buffer.from(bytes);
    changed[0] ^= 1;
    await writeFile(absolute, changed);
    await assert.rejects(verify(candidate), /digest/, path);
    await writeFile(absolute, bytes.subarray(0, bytes.length - 1));
    await assert.rejects(verify(candidate), /size/, path);
    await writeFile(absolute, bytes);
  }
});

test("intact metadata and payload still refuse unexplained inert files or directories", async (t) => {
  const candidate = await fixture(t, "daemon");
  for (const path of ["extra.txt", "gjc-remote-bot.exe", "resources/native-control/build/Release/unlisted.dll", "node_modules/example/nested/unlisted.node"]) {
    await put(candidate.packageRoot, path, Buffer.from("inert undeclared companion; never loaded"));
    await assert.rejects(verify(candidate), /membership/, path);
    await rm(pathAt(candidate.packageRoot, path));
  }
  const directory = join(candidate.packageRoot, "empty-shadow-directory");
  await mkdir(directory);
  await assert.rejects(verify(candidate), /directory membership/);
  await assert.rejects(collectForegroundPayload({ packageRoot: candidate.packageRoot, role: "daemon" }), /unrepresented directory/);
});

test("rewriting adjacent inventory and manifest cannot redefine embedded expectations", async (t) => {
  const candidate = await fixture(t);
  const changedFiles = new Map(candidate.files);
  changedFiles.set(FOREGROUND_NATIVE_PATHS.addon, Buffer.from("different inert native fixture"));
  const changedInventory = inventoryFor("bot", changedFiles);
  const changedManifest = buildForegroundManifest(fields(), changedInventory);
  await put(candidate.packageRoot, FOREGROUND_NATIVE_PATHS.addon, changedFiles.get(FOREGROUND_NATIVE_PATHS.addon));
  await put(candidate.packageRoot, FOREGROUND_INVENTORY_PATH, foregroundInventoryBytes(changedInventory, { role: "bot" }));
  await put(candidate.packageRoot, FOREGROUND_MANIFEST_PATH, foregroundManifestBytes(changedManifest, changedInventory));
  await assert.rejects(verify(candidate), /size|digest/);
  await assert.rejects(verify(candidate, null), /descriptor/);
  await assert.rejects(verifyForegroundPackageFiles({ packageRoot: candidate.packageRoot, executablePath: candidate.executablePath }), /descriptor/);
});

test("adjacent metadata must match pinned bytes and strict canonical JSON", async (t) => {
  const candidate = await fixture(t);
  for (const path of [FOREGROUND_INVENTORY_PATH, FOREGROUND_MANIFEST_PATH]) {
    const original = await readFile(pathAt(candidate.packageRoot, path));
    const pretty = Buffer.from(JSON.stringify(JSON.parse(original.toString("utf8")), null, 2));
    const trailing = Buffer.concat([original, Buffer.from(" ")]);
    const bom = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), original]);
    const duplicate = Buffer.concat([Buffer.from('{"schemaVersion":1,'), original.subarray(1)]);
    const invalidUtf8 = Buffer.from([0xff]);
    for (const bytes of [pretty, trailing, bom, duplicate, invalidUtf8]) {
      await put(candidate.packageRoot, path, bytes);
      await assert.rejects(verify(candidate), /size|digest/);
      // Even a descriptor pinning malformed bytes cannot make them canonical.
      const descriptor = clone(candidate.descriptor);
      const binding = path === FOREGROUND_INVENTORY_PATH ? descriptor.inventory : descriptor.manifest;
      binding.size = bytes.length;
      binding.sha256 = sha256(bytes);
      await assert.rejects(verify(candidate, descriptor), /canonical|BOM|duplicate|UTF-8|size|digest/);
    }
    await put(candidate.packageRoot, path, original);
  }
});

test("matching metadata hashes cannot hide role/build/source/lock/compiler disagreement", async (t) => {
  const candidate = await fixture(t);
  for (const mutate of [
    (value) => { value.buildId = "other-build"; },
    (value) => { value.source.commit = "e".repeat(40); },
    (value) => { value.source.treeOid = "d".repeat(40); },
    (value) => { value.lock.sha256 = "c".repeat(64); },
    (value) => { value.compiler.sha256 = "b".repeat(64); },
    (value) => { value.inventory.treeFingerprint = "a".repeat(64); },
  ]) {
    const descriptor = clone(candidate.descriptor);
    mutate(descriptor);
    await assert.rejects(verify(candidate, descriptor), /identit/);
  }
  const other = buildForegroundManifest({ ...fields(), buildId: "other-build" }, candidate.inventory);
  await put(candidate.packageRoot, FOREGROUND_MANIFEST_PATH, foregroundManifestBytes(other, candidate.inventory));
  await assert.rejects(verify(candidate), /size|digest/);
  const daemon = await fixture(t, "daemon");
  const wrongSdkClosure = clone(daemon.descriptor);
  wrongSdkClosure.sdk.closureSha256 = "a".repeat(64);
  await assert.rejects(verify(daemon, wrongSdkClosure), /identit/);
});

test("physical trust must equal the complete embedded pins even when payload digests agree", async (t) => {
  for (const trust of [
    { version: 1, keys: [] },
    { version: 1, keys: [{ ...TRUST.keys[0], keyId: "unreviewed-key-id" }] },
    { version: 1, keys: [...TRUST.keys, { ...TRUST.keys[0], keyId: "additional-key-id" }] },
    { version: 1, keys: [{ ...TRUST.keys[0], algorithm: "p256" }] },
  ]) {
    const files = payload();
    files.set(FOREGROUND_NATIVE_PATHS.trust, jsonBytes(trust));
    const candidate = await fixture(t, "bot", files);
    await assert.rejects(verify(candidate), /trust|SPKI|algorithm/);
  }
});

test("physical native/SDK package identity is checked independently of digest membership", async (t) => {
  for (const [role, path, metadata] of [
    ["bot", FOREGROUND_NATIVE_PATHS.package, { name: "wrong-native", version: "2.1.0" }],
    ["bot", FOREGROUND_NATIVE_PATHS.package, { name: "@gjc-remote/native-control", version: "2.1.0", nativeControlContract: { version: 5, revision: 2, napi: 8, platforms: ["win32-x64"] } }],
    ["daemon", `${SDK_ROOT}package.json`, { name: "@gajae-code/coding-agent", version: "0.20.1" }],
  ]) {
    const files = payload(role);
    files.set(path, jsonBytes(metadata));
    const candidate = await fixture(t, role, files);
    await assert.rejects(verify(candidate), /physical .* package identity/);
  }
});

test("runtime API accepts no path overrides and refuses this nonproduct test executable", async (t) => {
  const candidate = await fixture(t);
  await assert.rejects(verifyForegroundPackage({ descriptor: candidate.descriptor, packageRoot: candidate.packageRoot }), /runtime verification options/);
  await assert.rejects(verifyForegroundPackage({ descriptor: candidate.descriptor, executablePath: candidate.executablePath }), /runtime verification options/);
  await assert.rejects(verifyForegroundPackage({ descriptor: candidate.descriptor }), /running Bun\/target identity|actual role EXE name/);
  for (const change of [
    { packageRoot: "." },
    { packageRoot: `${candidate.packageRoot}${sep}.` },
    { packageRoot: `${candidate.packageRoot}${sep}` },
    { executablePath: join(candidate.packageRoot, "gjc-remote-daemon.exe") },
    { executablePath: join(candidate.packageRoot, "other", "gjc-remote-bot.exe") },
  ]) await assert.rejects(verifyForegroundPackageFiles({ descriptor: candidate.descriptor, packageRoot: candidate.packageRoot, executablePath: candidate.executablePath, ...change }));
});

test("inert EXE digest is deliberately not self-attested; independent prelaunch admission remains required", async (t) => {
  const candidate = await fixture(t);
  const before = foregroundDescriptorBytes(candidate.descriptor);
  await writeFile(candidate.executablePath, Buffer.from("different inert EXE bytes; still never executed"));
  const report = await verify(candidate);
  assert.equal(report.assurance, "payload-integrity-only");
  assert.deepEqual(foregroundDescriptorBytes(report.descriptor), before);
  assert.ok(report.externalPrerequisites[0].includes("actual EXE digest"));
  assert.equal(Object.hasOwn(report, "executableSha256"), false);
  await truncate(candidate.executablePath, 0);
  await assert.rejects(verify(candidate), /EXE size/);
});

test("hard links refuse even when their bytes and declared inventory are intact", async (t) => {
  const candidate = await fixture(t);
  const other = await stage(t);
  const alias = join(other.packageRoot, "inert-hardlink-alias");
  for (const path of [FOREGROUND_NATIVE_PATHS.addon, FOREGROUND_INVENTORY_PATH, FOREGROUND_MANIFEST_PATH, "gjc-remote-bot.exe"]) {
    await link(pathAt(candidate.packageRoot, path), alias);
    await assert.rejects(verify(candidate), /hard-linked/);
    await assert.rejects(collectForegroundPayload({ packageRoot: candidate.packageRoot, role: "bot" }), /hard-linked/);
    await rm(alias);
  }
});

test("directory links and linked package ancestors refuse without following inert replacements", async (t) => {
  const candidate = await fixture(t);
  const other = await stage(t);
  const resources = join(candidate.packageRoot, "resources");
  const target = join(other.packageRoot, "inert-resources-target");
  await rename(resources, target);
  try {
    await symlink(target, resources, process.platform === "win32" ? "junction" : "dir");
  } catch (error) {
    if (error.code !== "EPERM" && error.code !== "EACCES" && error.code !== "ENOTSUP") throw error;
    t.skip(`directory links unavailable: ${error.code}`);
    return;
  }
  await assert.rejects(verify(candidate), /unsafe|no-follow|membership/);
  await assert.rejects(collectForegroundPayload({ packageRoot: candidate.packageRoot, role: "bot" }), /unsafe|no-follow|membership|role payload/);
  await assert.rejects(verifyForegroundPackageFiles({ descriptor: candidate.descriptor, packageRoot: resources, executablePath: join(resources, "gjc-remote-bot.exe") }), /no-follow/);
});

test("regular-file links are refused before any load", async (t) => {
  const candidate = await fixture(t);
  const other = await stage(t);
  const original = pathAt(candidate.packageRoot, FOREGROUND_NATIVE_PATHS.addon);
  const inertTarget = join(other.packageRoot, "inert-native-target");
  await rename(original, inertTarget);
  try {
    await symlink(inertTarget, original, "file");
  } catch (error) {
    if (error.code !== "EPERM" && error.code !== "EACCES" && error.code !== "ENOTSUP") throw error;
    t.skip(`file links unavailable: ${error.code}`);
    return;
  }
  await assert.rejects(verify(candidate), /unsafe|no-follow|membership/);
});

test("descriptor metadata lengths and digest bindings have strict numeric and byte bounds", () => {
  const inventory = inventoryFor();
  const manifest = buildForegroundManifest(fields(), inventory);
  const descriptor = buildForegroundDescriptor(manifest, inventory);
  for (const field of ["manifest", "inventory"]) {
    const maximum = field === "manifest" ? FOREGROUND_PACKAGE_LIMITS.manifestBytes : FOREGROUND_PACKAGE_LIMITS.inventoryBytes;
    for (const size of [1, maximum]) {
      const valid = clone(descriptor);
      valid[field].size = size;
      assert.doesNotThrow(() => validateForegroundDescriptor(valid));
    }
    for (const size of [-0, -1, 0, 1.5, Infinity, maximum + 1]) {
      const bad = clone(descriptor);
      bad[field].size = size;
      assert.throws(() => validateForegroundDescriptor(bad));
    }
    for (const sha of [null, "", "0".repeat(63), "F".repeat(64)]) {
      const bad = clone(descriptor);
      bad[field].sha256 = sha;
      assert.throws(() => validateForegroundDescriptor(bad));
    }
  }
  const mismatch = clone(manifest);
  mismatch.inventory.size += 1;
  assert.throws(() => validateForegroundManifest(mismatch, inventory), /binding/);
  const unknownField = { ...manifest, manifestSha256: sha256(canonicalJsonBytes(manifest)) };
  assert.throws(() => validateForegroundManifest(unknownField, inventory));
});
