import assert from 'node:assert/strict';
import { generateKeyPairSync, createHash, sign } from 'node:crypto';
import { chmod, copyFile, link, mkdir, mkdtemp, readdir, readFile, realpath, rm, symlink, writeFile, lstat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, posix } from 'node:path';
import test from 'node:test';
import { canonicalJsonBytes, utf8Compare } from '../../shared/strict-json.js';
import { capabilities, capabilitySignatures, contractRevision } from '../../native-control/src/capabilities.js';
import { verifyPinnedNativeBuildManifest } from '../../native-control/src/native-provenance.js';
import { matchesLinuxFirstInstallRelease, verifyLinuxFirstInstallRelease } from '../../native-control/scripts/build-service-release.mjs';
import { compareControllerLoadEdges, validateControllerInventory, validateFirstInstallGraph } from '../../native-control/src/service-controller-inventory.js';
import { CONTROLLER_NATIVE_PURPOSE, controllerNativeContract, controllerNativeSignaturePreimage, verifyControllerNativeBuildManifest } from '../../native-control/src/service-controller-native-provenance.js';
import { parseFirstInstallArguments, runFirstInstallOffline } from '../verify-linux-first-install.mjs';
import { firstInstallCopySha256 } from '../linux-first-install-copy.mjs';
import { renderFirstInstallNetworkTemplate } from '../../native-control/src/service-linux-first-install-scope.js';
import { FIRST_INSTALL_FIXED, FIRST_INSTALL_LOADER, inventoryFirstInstallTree, inspectFirstInstallElf, inspectFirstInstallJavascript,
  parseFirstInstallLoadSpecification, prepareFirstInstallCandidate, checkControllerBuildMeasurement,
  FIRST_INSTALL_ECMA_PARSER, firstInstallPolicyBindingBytes, verifyFirstInstallDeclaredLoads,
  bindFirstInstallPlatformSlot, readFirstInstallDiscoveryJavascript,
  inspectFirstInstallControllerFdSource, verifyFirstInstallControllerFdRoute,
  verifyFirstInstallPackageRoute, verifyFirstInstallParserBytes } from '../linux-first-install-stage.mjs';

const digest = (bytes) => createHash('sha256').update(bytes).digest('hex');
const incomplete = { code: 'FIRST_INSTALL_CLOSURE_INCOMPLETE' };
const linux = { skip: process.platform !== 'linux' || process.getuid?.() === 0 ? 'nonroot Linux descriptor/permission test' : false };
async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'gjc-first-install-offline-test-'));
  await chmod(root, 0o700);
  t.after(() => rm(root, { recursive: true, force: true }));
  return root;
}

test('offline CLI prepares, inspects and compares reports but cannot approve, install or stop', () => {
  assert.equal(parseFirstInstallArguments(['prepare', '--inputs', './inputs.json', '--output', './candidate']).command, 'prepare');
  assert.equal(parseFirstInstallArguments(['inspect-stage', '--candidate', './candidate']).command, 'inspect-stage');
  assert.equal(parseFirstInstallArguments(['verify-reports', '--candidate', './candidate', '--binding', './issuer.json',
    '--evidence', './reports']).command, 'verify-reports');
  for (const args of [[], ['install'], ['stop'], ['verify-reports'], ['prepare', '--output', 'x'],
    ['prepare', '--output', 'x', '--output', 'y'], ['prepare', '--output', 'x', '--binding', 'approved'],
    ['prepare', '--inputs', 'x', '--output', 'y', '--root'], ['inspect-stage', '--candidate', 'x', '--binding', 'y'],
    ['prepare', '--inputs', '\nsecret', '--output', 'x'], ['inspect-stage', '--candidate', '--root'], [null]]) {
    assert.throws(() => parseFirstInstallArguments(args), { code: 'FIRST_INSTALL_USAGE' });
  }
});

test('release and guest scope is pinned to the unchanged signed rc15 subject, not supplied by flags', () => {
  assert.equal(FIRST_INSTALL_FIXED.applicationFingerprint, '7fcce1e7e07fcd4e06ff2ba74c6cec3990d10431ea65692575f9bdfb4b499b2e');
  assert.equal(FIRST_INSTALL_FIXED.archiveSha256, '6c4fd377c178a2c474e2196fb6bfe827739dbbe0a383f336441e9678562bed7d');
  assert.equal(FIRST_INSTALL_FIXED.guest, 'gjc-issue240-first-install');
  assert.equal(FIRST_INSTALL_FIXED.generationPath, '/opt/gjc-first-install/g003-first-install-v1');
  assert.ok(Object.isFrozen(FIRST_INSTALL_FIXED));
});

test('the historical application identity is independent of the controller source and cannot be selected by callers', async (t) => {
  const manifest = {
    target: { platform: 'linux', architecture: 'x64' },
    source: { commit: '1c5c6d4ee81f3ca6261937180a778891f62301ce' },
    manifestFingerprint: FIRST_INSTALL_FIXED.applicationFingerprint,
    archive: { sha256: FIRST_INSTALL_FIXED.archiveSha256 },
  };
  assert.equal(matchesLinuxFirstInstallRelease(manifest), true);
  for (const change of [{ source: { commit: 'a'.repeat(40) } }, { manifestFingerprint: 'b'.repeat(64) },
    { archive: { sha256: 'c'.repeat(64) } }, { target: { platform: 'linux', architecture: 'arm64' } },
    { target: { platform: 'win32', architecture: 'x64' } }]) {
    assert.equal(matchesLinuxFirstInstallRelease({ ...manifest, ...change }), false);
  }
  const candidateDirectory = await realpath(await fixture(t));
  await assert.rejects(verifyLinuxFirstInstallRelease({ candidateDirectory, releaseSequence: 16 }),
    { code: 'SERVICE_RELEASE_INPUT_INVALID' });
  // Exercise the complete historical contract hash before the empty directory is refused.
  await assert.rejects(verifyLinuxFirstInstallRelease({ candidateDirectory }),
    { code: 'SERVICE_RELEASE_CANDIDATE_INVALID' });
});

test('first-install manager programs require literal spawn targets, matching guards and fixed forwarding', async () => {
  const path = 'native-control/src/service-linux-install-command.js';
  const source = await readFile(new URL(`../../${path}`, import.meta.url), 'utf8');
  const calls = inspectFirstInstallJavascript(source, path).filter(site => site.loader === 'spawnSync');
  assert.deepEqual(calls.map(site => site.specifier).sort(), ['/usr/bin/busctl', '/usr/bin/journalctl', '/usr/bin/systemctl']);
  assert.ok(calls.every(site => site.argumentsProfile?.kind === 'fixed-first-install-manager-executable'));
  for (const [before, after, executable] of [
    ['program === SYSTEMCTL', 'program !== SYSTEMCTL', '/usr/bin/systemctl'],
    ['program === BUSCTL', 'program === JOURNALCTL', '/usr/bin/busctl'],
    ["spawnSync('/usr/bin/busctl'", 'spawnSync(BUSCTL', '/usr/bin/busctl'],
    ["spawnSync('/usr/bin/busctl', argv", "spawnSync('/usr/bin/busctl', []", '/usr/bin/busctl'],
  ]) {
    const altered = inspectFirstInstallJavascript(source.replace(before, after), path);
    assert.equal(altered.find(site => site.specifier === executable).argumentsProfile.kind,
      'unsupported-fixed-subprocess-arguments', before);
  }
});

test('absent, incomplete, malformed and G002 minimal inventory refuse specifically as incomplete closure', () => {
  for (const bytes of [Buffer.from('{}'), Buffer.from('{'), canonicalJsonBytes({ schemaVersion: 2,
    kind: 'gjc-remote-controller-private-code-inventory', profileRequirements: ['disposable-development-only', 'not-closure-authority'] }),
  canonicalJsonBytes({ schemaVersion: 1, kind: 'gjc-first-install-complete-load-specification', inventory: {},
    aliases: [], javascript: [], elf: [], dataFiles: [], entrypoints: {}, loaderNamespace: {} })]) {
    assert.throws(() => parseFirstInstallLoadSpecification(bytes), incomplete);
  }
});

test('incomplete declaration fails before creating a candidate or generating policies', linux, async (t) => {
  const root = await fixture(t);
  const specification = join(root, 'loads.json'), inputs = join(root, 'inputs.json'), output = join(root, 'candidate');
  await writeFile(specification, '{}');
  await writeFile(inputs, JSON.stringify({ schemaVersion: 1, kind: 'gjc-first-install-offline-inputs', sourceCommit: 'a'.repeat(40),
    reviewedTreeSha256: 'b'.repeat(64), controllerRoot: '/not-read', systemRoot: '/not-read', releaseDirectory: '/not-read',
    loadSpecification: specification, subjects: {} }));
  // The offline installer rejects non-x64 hosts before reading the declaration.
  const expected = process.arch === 'x64' ? incomplete : { code: 'FIRST_INSTALL_NONROOT_LINUX_REQUIRED' };
  await assert.rejects(prepareFirstInstallCandidate({ output, inputs }), expected);
  await assert.rejects(lstat(output), { code: 'ENOENT' });
});

test('copy commitment covers hidden entries, modes, file bytes and link targets but not build timestamps', linux, async (t) => {
  const root = await fixture(t);
  const entry = join(root, 'entry');
  await writeFile(entry, 'exact');
  await chmod(entry, 0o644);
  await symlink('entry', join(root, 'alias'));
  const expected = await firstInstallCopySha256(root);
  assert.match(expected, /^[0-9a-f]{64}$/);
  await writeFile(entry, 'exact');
  assert.equal(await firstInstallCopySha256(root), expected);
  await writeFile(entry, 'other');
  assert.notEqual(await firstInstallCopySha256(root), expected);
  await writeFile(entry, 'exact');
  await chmod(entry, 0o444);
  assert.notEqual(await firstInstallCopySha256(root), expected);
  await chmod(entry, 0o644);
  await writeFile(join(root, '.hidden'), 'data');
  assert.notEqual(await firstInstallCopySha256(root), expected);
  await rm(join(root, '.hidden'));
  await rm(join(root, 'alias'));
  await symlink('./entry', join(root, 'alias'));
  assert.notEqual(await firstInstallCopySha256(root), expected);
  await link(entry, join(root, 'duplicate'));
  await assert.rejects(firstInstallCopySha256(root), { code: 'FIRST_INSTALL_CANDIDATE_MISMATCH' });
});

test('tree copying binds actual mode, bytes and contained declared package-bin aliases, not a git HEAD', linux, async (t) => {
  const root = await fixture(t), source = join(root, 'source'), copy = join(root, 'copy');
  await mkdir(source, { mode: 0o700 }); await mkdir(copy, { mode: 0o700 });
  await mkdir(join(source, 'bin'), { mode: 0o700 });
  await writeFile(join(source, 'entry.js'), '#!/usr/bin/env node\n', { mode: 0o644 });
  await writeFile(join(source, 'empty'), '', { mode: 0o644 });
  await symlink('../entry.js', join(source, 'bin/service'));
  const aliases = [{ path: 'bin/service', target: '../entry.js' }];
  const first = await inventoryFirstInstallTree(source, aliases, copy);
  assert.deepEqual(await inventoryFirstInstallTree(copy, aliases), first);
  assert.equal(first.find((file) => file.path === 'bin/service').kind, 'symlink');
  assert.equal(first.find((file) => file.path === 'empty').byteLength, 0);
  await writeFile(join(source, 'entry.js'), 'different working-tree bytes');
  assert.notDeepEqual(await inventoryFirstInstallTree(source, aliases), first);
});

test('read-only payload directories are populated privately before their measured mode is applied', linux, async (t) => {
  const root = await fixture(t);
  const source = join(root, 'source'), copy = join(root, 'copy');
  await mkdir(join(source, 'runtime'), { recursive: true });
  await mkdir(copy);
  await writeFile(join(source, 'runtime', 'node'), 'inert', { mode: 0o555 });
  await chmod(join(source, 'runtime'), 0o555);
  try {
    const expected = await inventoryFirstInstallTree(source, [], copy);
    assert.deepEqual(await inventoryFirstInstallTree(copy), expected);
    assert.equal((await lstat(join(copy, 'runtime'))).mode & 0o777, 0o555);
  } finally {
    for (const path of [source, copy]) await chmod(join(path, 'runtime'), 0o700);
  }
});

test('unlisted links, traversal, hardlinks, foreign mutable modes and special destinations never become copied evidence', linux, async (t) => {
  const root = await fixture(t);
  for (const name of ['unlisted', 'escape', 'hardlink', 'writable']) {
    const source = join(root, name); await mkdir(source, { mode: 0o700 });
    await writeFile(join(source, 'source'), 'bytes', { mode: 0o644 });
    if (name === 'unlisted') await symlink('source', join(source, 'alias'));
    if (name === 'escape') await symlink('../outside', join(source, 'alias'));
    if (name === 'hardlink') await link(join(source, 'source'), join(source, 'alias'));
    if (name === 'writable') await chmod(join(source, 'source'), 0o666);
    await assert.rejects(inventoryFirstInstallTree(source, name === 'escape' ? [{ path: 'alias', target: '../outside' }] : []));
  }
});

function elfImage(dynamic = false) {
  const bytes = Buffer.alloc(512);
  bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
  bytes.writeUInt16LE(2, 16); bytes.writeUInt16LE(62, 18); bytes.writeUInt32LE(1, 20);
  bytes.writeBigUInt64LE(64n, 32); bytes.writeUInt16LE(64, 52); bytes.writeUInt16LE(56, 54); bytes.writeUInt16LE(dynamic ? 3 : 1, 56);
  const segment = (index, type, offset, length, address = 0n) => {
    const at = 64 + index * 56;
    bytes.writeUInt32LE(type, at); bytes.writeBigUInt64LE(BigInt(offset), at + 8);
    bytes.writeBigUInt64LE(address, at + 16); bytes.writeBigUInt64LE(BigInt(length), at + 32);
  };
  segment(0, 1, 0, bytes.length, 0x400000n);
  if (dynamic) {
    const interpreter = Buffer.from('/lib64/ld-linux-x86-64.so.2\0');
    segment(1, 3, 232, interpreter.length); interpreter.copy(bytes, 232);
    segment(2, 2, 288, 80);
    for (const [index, tag, value] of [[0, 5, 0x400180], [1, 10, 128], [2, 1, 0], [3, 29, 10]]) {
      bytes.writeBigUInt64LE(BigInt(tag), 288 + index * 16); bytes.writeBigUInt64LE(BigInt(value), 296 + index * 16);
    }
    Buffer.from('libc.so.6\0$ORIGIN/lib\0').copy(bytes, 384);
  }
  return bytes;
}

test('ELF loader/needed/runpath are read from actual headers; malformed, foreign and audit forms refuse without execution', () => {
  assert.deepEqual(inspectFirstInstallElf(elfImage()), { interpreter: null, needed: [], rpath: [], runpath: [] });
  assert.deepEqual(inspectFirstInstallElf(elfImage(true)), { interpreter: '/lib64/ld-linux-x86-64.so.2', needed: ['libc.so.6'], rpath: [], runpath: ['$ORIGIN/lib'] });
  for (const mutate of [(b) => b.writeUInt16LE(183, 18), (b) => b.writeBigUInt64LE(999999n, 32),
    (b) => b.writeUInt16LE(0, 56), (b) => b.writeBigUInt64LE(0x6ffffefbn, 288)]) {
    const bytes = elfImage(true); mutate(bytes); assert.throws(() => inspectFirstInstallElf(bytes), incomplete);
  }
  assert.throws(() => inspectFirstInstallElf(Buffer.from('not executable bytes')), incomplete);
  for (const name of ['link', 'missing']) {
    const bytes = elfImage(true);
    bytes.write(`$ORIGIN/${name}/../../lib\0`, 394);
    assert.throws(() => inspectFirstInstallElf(bytes), incomplete);
  }
});

test('reviewed JS load sites include literal imports, native opens and finite spawns while comments and regex text are inert', () => {
  const source = "import { spawn } from 'node:child_process';\n// import('evil')\nconst x = /require\\(evil\\)/;\nprocess.dlopen(m, '/proc/self/fd/6');\nspawn('/proc/self/fd/4', []);";
  const sites = inspectFirstInstallJavascript(source);
  assert.deepEqual(sites.map(({ loader, specifier }) => ({ loader, specifier })), [
    { loader: 'import', specifier: 'node:child_process' }, { loader: 'dlopen', specifier: '/proc/self/fd/6' },
    { loader: 'spawn', specifier: '/proc/self/fd/4' },
  ]);
  for (const source of ["eval('require(unknown)')", "new Function('code')", "import vm from 'node:vm'"]) {
    assert.throws(() => inspectFirstInstallJavascript(source), incomplete);
  }
  for (const source of ["import { spawn } from 'node:child_process'; spawn('fs', [])", "process.dlopen(module, 'node:fs')"]) {
    assert.throws(() => inspectFirstInstallJavascript(source), incomplete);
  }
  for (const source of ["`${import(path)}`", "process['dlopen'](m,path)"]) {
    assert.ok(inspectFirstInstallJavascript(source).some((site) => site.specifier === null));
  }
});

test('actual long HostRegistry named import and the fixed Worker URL have no arbitrary 64-token cutoff', async () => {
  const source = await readFile(new URL('../../bot/src/host-registry.js', import.meta.url), 'utf8');
  const start = source.indexOf('import {\n  CAPABILITIES,');
  const end = source.indexOf('} from "@gjc-remote/shared";', start) + '} from "@gjc-remote/shared";'.length;
  assert.ok(start >= 0 && end > start);
  assert.deepEqual(inspectFirstInstallJavascript(source.slice(start, end)).map(({ loader, specifier }) => ({ loader, specifier })),
    [{ loader: 'import', specifier: '@gjc-remote/shared' }]);
  const worker = "import { Worker } from 'node:worker_threads';\nnew Worker(new URL('./service-linux-status-bootstrap.js', import.meta.url), {});";
  assert.equal(inspectFirstInstallJavascript(worker).find((site) => site.loader === 'Worker').specifier, './service-linux-status-bootstrap.js');
  assert.equal(inspectFirstInstallJavascript(worker.replace('import.meta.url', 'callerBase')).find((site) => site.loader === 'Worker').specifier, null);
});

test('offline parser requires the fixed version and exact released parser bytes, not an incidental transitive install', async () => {
  const metadata = await readFile(new URL('../../node_modules/@babel/parser/package.json', import.meta.url));
  const entry = await readFile(new URL('../../node_modules/@babel/parser/lib/index.js', import.meta.url));
  assert.equal(verifyFirstInstallParserBytes(metadata, entry).entrySha256, digest(entry));
  const changed = Buffer.from(entry); changed[changed.length - 1] ^= 1;
  for (const [pkg, implementation] of [[metadata, changed], [Buffer.from(metadata.toString().replace('7.29.7', '7.29.8')), entry],
    [metadata, Buffer.alloc(0)], [Buffer.from('{}'), entry]]) {
    assert.throws(() => verifyFirstInstallParserBytes(pkg, implementation), { code: 'FIRST_INSTALL_PARSER_UNAVAILABLE' });
  }
});

test('maintained AST handles real nested canonical-JSON templates and only the reviewed retained adapter FD route', async () => {
  const strictJson = await readFile(new URL('../../shared/strict-json.js', import.meta.url), 'utf8');
  assert.deepEqual(inspectFirstInstallJavascript(strictJson, 'shared/strict-json.js').map(({ loader, specifier }) => ({ loader, specifier })),
    [{ loader: 'import', specifier: 'node:crypto' }]);
  const adapter = await readFile(new URL('../../native-control/src/service-linux-first-install-adapter.js', import.meta.url), 'utf8');
  assert.ok(inspectFirstInstallJavascript(adapter, 'native-control/src/service-linux-first-install-adapter.js')
    .some((site) => site.loader === 'dlopen' && site.verifiedSourceFd?.kind === 'verified-controller-source-fd'));
  const escaped = "const pattern = /[\\p{Cc}\\p{Cs}\\u2028]/u; const obj = { exec(value) { return pattern.exec(value); } };";
  assert.deepEqual(inspectFirstInstallJavascript(escaped), []);
  const shadow = "import { spawn } from 'node:child_process'; function data(spawn) { return spawn.exec(); }";
  assert.deepEqual(inspectFirstInstallJavascript(shadow).map(({ loader, specifier }) => ({ loader, specifier })),
    [{ loader: 'import', specifier: 'node:child_process' }]);
});

test('retained controller FD profile checks the unchanged source, verified callback and once-only protected source owner', async () => {
  const path = 'native-control/src/service-linux-first-install-adapter.js';
  const source = await readFile(new URL(`../../${path}`, import.meta.url), 'utf8');
  const checked = inspectFirstInstallControllerFdSource(source, source);
  assert.equal(checked.kind, 'verified-controller-source-fd');
  assert.equal(Buffer.byteLength(source), 25795);
  assert.equal(checked.sourceSha256, '3fd5292311132d9a4d6630757c307da0af4e56a6c79bfe6d551ab328ba85f68c');
  assert.equal(checked.functionSha256, '0b240e582161fc024fd46c28cc4b07f29c85875f8b22f4420a0295de0c591eea');
  assert.equal(checked.protectedFileSha256, '99bddd9dd2752facbccc556c4a668cf87aef07e2004ce47657196f099f2e9c99');
  assert.equal(checked.matchesBytesSha256, 'cdaf69ff18e00a22e9e3b337805256dbc2cc7be2ffa879292c28cfda96e636d9');
  assert.equal(checked.offset, 14608);
  assert.equal(checked.callbackOffset, 14004);
  assert.equal(checked.verifierOffset, 14102);
  assert.equal(checked.route, '/proc/self/fd/${fd}');
  assert.equal(checked.target, 'native-control/build/Release/native_control.node');
  assert.equal(checked.inheritedDescriptor, false);
  assert.equal(checked.runtimeSameObjectProof, false);
  const sites = inspectFirstInstallJavascript(source, path).filter((item) => item.loader === 'dlopen');
  assert.equal(sites.length, 1);
  const [site] = sites;
  assert.equal(site.offset, checked.offset);
  assert.deepEqual(site.verifiedSourceFd, checked);
  for (const changed of [
    source.replace('consume_install_v3', 'write_service_artifact_batch_v2'),
    source.replace('return Object.freeze({ native, installSession });', 'return Object.freeze({ native, installSession, addon });'),
    source.replace('assertControllerNativeExports(addon);', 'globalThis.leaked = addon.begin_install_v3;'),
    source.replace('const installSession = Object.freeze(', 'const installSession = ('),
    source.replace('native-control/build/Release/native_control.node', 'native-control/build/Release/other.node'),
    source.replace('LINUX_FIRST_INSTALL_ADAPTER_PATHS.addon, 0o555n', 'LINUX_FIRST_INSTALL_ADAPTER_PATHS.addon, 0o444n'),
    source.replace('constants.O_NOFOLLOW', '0'),
    source.replace('function loadController(fixture)', 'function loadController(fixture, verifyControllerNativeBuildManifest)'),
    source.replace('matchesBytes(addonBytes,', 'matchesBytes(otherBytes,'),
    source.replace('checked.manifestSha256 !==', 'checked.manifestSha256 ==='),
    source.replace('const checked = verifyControllerNativeBuildManifest', 'const checked = otherVerifier'),
    source.replace('matchesBytes(addonBytes,', 'process.dlopen({}, `/proc/self/fd/${fd}`); matchesBytes(addonBytes,'),
    source.replace('const addon = module.exports;', 'process.dlopen(module, `/proc/self/fd/${fd}`); const addon = module.exports;'),
    source.replace('`/proc/self/fd/${fd}`', 'LINUX_FIRST_INSTALL_ADAPTER_PATHS.addon'),
    source.replace('process.dlopen(module, `/proc/self/fd/${fd}`);', ''),
    source.replace('protectedFile(LINUX_FIRST_INSTALL_ADAPTER_PATHS.addon,', 'protectedFile(LINUX_FIRST_INSTALL_ADAPTER_PATHS.node,'),
    source.replace('const fd = openSync(path,', 'const fd = openSync(otherPath,'),
    source.replace('readSync(fd, bytes,', 'readSync(otherFd, bytes,'),
    source.replace('const result = action(bytes, fd);', 'const alias = fd; const result = action(bytes, fd);'),
    source.replace('digest(bytes) !== expectedCommitment.sha256', 'digest(bytes) === expectedCommitment.sha256'),
    source.replace('action(bytes, fd)', 'action(bytes, otherFd)'),
    source.replace('(addonBytes, fd) => {', '(addonBytes, otherFd) => {'),
    source.replace('const module = { exports: {} };\n    process.dlopen', 'fd = alternateFd;\n    const module = { exports: {} };\n    process.dlopen'),
    source.replace('`/proc/self/fd/${fd}`', '`/proc/self/fd/${otherFd}`'),
    source.replace('verifyControllerNativeBuildManifest({ ...metadata, addonBytes })', 'verifyControllerNativeBuildManifest({ ...metadata, addonBytes: otherBytes })'),
    source.replace('process.dlopen(module, `/proc/self/fd/${fd}`)', '((fd) => process.dlopen(module, `/proc/self/fd/${fd}`))(otherFd)'),
    source.replace('closeSync(fd)', 'closeSync(otherFd)'),
    source.replace('closeSync(fd)', 'closeSync(fd); closeSync(fd)'),
    source.replace("closeSync(fd); } catch { deny('SERVICE_IO_FAILED', true);", 'closeSync(fd); } catch {'),
  ]) {
    assert.notEqual(changed, source);
    assert.throws(() => inspectFirstInstallControllerFdSource(changed, source), incomplete);
    assert.throws(() => inspectFirstInstallControllerFdSource(changed, changed),
      (error) => error.code === incomplete.code && error.unresolved[0].reason === 'verified-controller-source-fd-structure',
      'the structural predicate must refuse independently of the outer hash');
    assert.throws(() => inspectFirstInstallJavascript(changed, path), incomplete);
  }
  const shifted = source.replace('process.dlopen(module,', ' process.dlopen(module,');
  assert.notEqual(shifted, source);
  assert.throws(() => inspectFirstInstallControllerFdSource(shifted, source), incomplete);
  assert.throws(() => inspectFirstInstallControllerFdSource(shifted, shifted),
    (error) => error.code === incomplete.code && error.unresolved[0].reason === 'verified-controller-source-fd-pins');
  assert.throws(() => inspectFirstInstallJavascript(shifted, path), incomplete);
  assert.equal(inspectFirstInstallJavascript('const module = {exports:{}}; process.dlopen(module, `/proc/self/fd/${fd}`);', 'other.js')[0].specifier, null);
  for (const [path, loader, routes] of [
    ['native-control/src/service-status-worker-entrypoint.js', 'dlopen', ['/proc/self/fd/5', '/proc/self/fd/6']],
    ['native-control/src/service-status-host-launch.js', 'spawn', ['/proc/self/fd/4', '/proc/self/exe']],
  ]) {
    const source = await readFile(new URL(`../../${path}`, import.meta.url), 'utf8');
    const calls = inspectFirstInstallJavascript(source, path).filter((site) => site.loader === loader);
    assert.deepEqual(calls.map((site) => site.specifier).sort(), [...routes].sort());
    assert.ok(calls.every((site) => site.verifiedSourceFd === undefined));
  }
});

test('loader return values, process properties, regex methods and literal template suffixes are data, not opaque execution', () => {
  const source = "import { spawnSync } from 'node:child_process';\n" +
    "const argv = process.argv; const env = process['env']; const first = argv[0];\n" +
    "const run = spawnSync('/usr/bin/setpriv', []); if (run.error) throw run.error;\n" +
    "const matched = /exec/.exec(first); const data = { import: 'require', exec: matched };\n" +
    "const reason = `${first}-spawn`;";
  assert.deepEqual(inspectFirstInstallJavascript(source).map(({ loader, specifier }) => ({ loader, specifier })), [
    { loader: 'import', specifier: 'node:child_process' }, { loader: 'spawnSync', specifier: '/usr/bin/setpriv' },
  ]);
  const commonjs = "const { spawn: launch } = require('node:child_process'); launch('/usr/bin/true', []);";
  assert.deepEqual(inspectFirstInstallJavascript(commonjs).map(({ loader, specifier }) => ({ loader, specifier })), [
    { loader: 'require', specifier: 'node:child_process' }, { loader: 'spawn', specifier: '/usr/bin/true' },
  ]);
  for (const unsafe of ["process[selector](module, path)", "opaqueConsumer(module)", "process.dlopen(process, file)",
    "import { spawn } from 'node:child_process'; const launch = spawn; launch.call(null, file, []);",
    "import * as child from 'node:child_process'; child[selector](file)"]) {
    assert.throws(() => inspectFirstInstallJavascript(unsafe), incomplete);
  }
  for (const unresolved of ["const p = process; p['dlopen'](module, path)", "`${require(file)}`"]) {
    assert.ok(inspectFirstInstallJavascript(unresolved).some((site) => site.specifier === null));
  }
  assert.equal(inspectFirstInstallJavascript('process.dlopen(module, `/proc/self/fd/${fd}`);')[0].specifier, null);
});

test('initial seed binds the exact lexical const definition and call; altered bases, shadows and checkout require stay unresolved', async () => {
  const name = 'native-control/src/service-linux-status-bootstrap.js';
  const source = await readFile(new URL(`../../${name}`, import.meta.url), 'utf8');
  const seed = inspectFirstInstallJavascript(source, name).filter((site) => site.loader === 'dlopen');
  assert.equal(seed.length, 1);
  assert.equal(seed[0].specifier, '../build/Release/service-status-bridge.node');
  assert.equal(seed[0].definitionOffset, source.indexOf("const path = fileURLToPath(new URL('../build/Release/service-status-bridge.node'"));
  for (const changed of [source.replace('../build/Release/service-status-bridge.node', '../build/Release/other.node'),
    source.replace('import.meta.url', 'callerBase'), source.replace('process.dlopen(module, path)', 'process.dlopen(module, callerPath)'),
    source.replace('process.dlopen(module, path)', '((path) => process.dlopen(module, path))(callerPath)')]) {
    assert.ok(inspectFirstInstallJavascript(changed, name).filter((site) => site.loader === 'dlopen').every((site) => site.specifier === null));
  }
  const checkout = await readFile(new URL('../../native-control/src/index.js', import.meta.url), 'utf8');
  assert.ok(inspectFirstInstallJavascript(checkout, 'native-control/src/index.js').some((site) => site.loader === 'require' && site.specifier === null));
});

const statePath = 'native-control/build/Release/service-host-state';
const stateCommand = `${FIRST_INSTALL_FIXED.generationPath}/controller/${statePath}`;
test('only the actual fixed getent, controller ELF and setpriv observer argv chains receive closed command profiles', async () => {
  for (const [path, executable, kind] of [
    ['native-control/src/service-compatibility.js', '/usr/bin/getent', 'fixed-daemon-account-lookup'],
    ['native-control/src/service-linux-host-state-executor.js', stateCommand, 'fixed-controller-host-state'],
    ['native-control/src/service-linux-install-observation.js', '/usr/bin/setpriv', 'fixed-setpriv-node-observer'],
  ]) {
    const source = await readFile(new URL(`../../${path}`, import.meta.url), 'utf8');
    const call = inspectFirstInstallJavascript(source, path).find((site) => site.specifier === executable);
    assert.ok(call); assert.equal(call.argumentsProfile.kind, kind);
    const changed = executable === '/usr/bin/getent' ? source.replace("['passwd', roles.daemon", "['shadow', roles.daemon")
      : executable === stateCommand ? source.replace('[], {', "['--root'], {")
        : source.replace("'--clear-groups'", "'--keep-groups'");
    const altered = inspectFirstInstallJavascript(changed, path).find((site) => site.specifier === executable);
    assert.equal(altered.argumentsProfile.kind, 'unsupported-fixed-subprocess-arguments');
    if (executable === stateCommand) {
      assert.equal(call.argumentsProfile.executorSha256, digest(source));
      for (const mutation of [source.replace('LANG:', 'LD_PRELOAD:'), source.replace("cwd:'/'", "cwd:'/tmp'"),
        source.replace(stateCommand, '/usr/bin/python3'), source.replace('shell:false', 'shell:true')]) {
        assert.ok(!inspectFirstInstallJavascript(mutation, path).some((site) => site.argumentsProfile?.kind === kind));
      }
    }
    if (kind === 'fixed-setpriv-node-observer') assert.deepEqual(call.argumentsProfile.codeInputs.map((input) => input.path),
      ['runtime/bin/node', 'native-control/scripts/observe-linux-first-install-process.mjs']);
  }
});

test('only a private build joins the already running registry, never the production daemon', async () => {
  const original = await readFile(new URL('../../native-control/src/systemd/gjc-remote-daemon@.service', import.meta.url));
  const result = renderFirstInstallNetworkTemplate(original, 'systemd-private');
  const guest = renderFirstInstallNetworkTemplate(original, 'guest-loopback');
  assert.doesNotMatch(original.toString(), /NetworkNamespacePath|PrivateNetwork|JoinsNamespaceOf|gjc-first-install-registry/);
  assert.equal(guest.toString(), original.toString().replace('[Service]\n', '[Service]\nPrivateNetwork=no\n'));
  assert.equal(result.toString(), original.toString().replace('[Service]\n', '[Service]\nPrivateNetwork=yes\n')
    .replace('After=network-online.target\n', 'After=network-online.target gjc-first-install-registry.service\n' +
      'Requisite=gjc-first-install-registry.service\nJoinsNamespaceOf=gjc-first-install-registry.service\n'));
  assert.throws(() => renderFirstInstallNetworkTemplate(original, 'auto'), { code: 'FIRST_INSTALL_TEMPLATE_INVALID' });
  assert.deepEqual(original, await readFile(new URL('../../native-control/src/systemd/gjc-remote-daemon@.service', import.meta.url)));
  for (const altered of [result, guest, Buffer.from('[Service]\n[Service]\n'), Buffer.from('no service section')]) {
    assert.throws(() => renderFirstInstallNetworkTemplate(altered), { code: 'FIRST_INSTALL_TEMPLATE_INVALID' });
  }
});

async function platformSlotFixture(t) {
  const root = await fixture(t), originalRoot = join(root, 'reviewed'), stagingRoot = join(root, 'isolated');
  const path = 'native-control/src/service-platform-dependencies.js';
  const fixturePath = 'native-control/test-fixtures/first-install-platform-dependencies.mjs';
  for (const base of [originalRoot, stagingRoot]) {
    await mkdir(join(base, dirname(path)), { recursive: true, mode: 0o700 });
    await chmod(base, 0o700);
  }
  await mkdir(join(originalRoot, dirname(fixturePath)), { recursive: true, mode: 0o700 });
  const original = await readFile(new URL(`../../${path}`, import.meta.url));
  const emitted = await readFile(new URL(`../../${fixturePath}`, import.meta.url));
  await writeFile(join(originalRoot, path), original, { mode: 0o644 });
  await writeFile(join(originalRoot, fixturePath), emitted, { mode: 0o644 });
  await writeFile(join(stagingRoot, path), original, { mode: 0o644 });
  const copiedTree = await inventoryFirstInstallTree(stagingRoot);
  return { originalRoot, stagingRoot, path, fixturePath, original, emitted, copiedTree };
}

test('platform slot emits only the maintained refusal fixture and binds original mode/hash plus exact emitted bytes', linux, async (t) => {
  const f = await platformSlotFixture(t);
  const receipt = await bindFirstInstallPlatformSlot({ ...f, create: true });
  assert.deepEqual(receipt.original, { mode: 0o644, byteLength: f.original.length, sha256: digest(f.original) });
  assert.deepEqual(receipt.fixture, { path: f.fixturePath, mode: 0o644, byteLength: f.emitted.length, sha256: digest(f.emitted) });
  assert.deepEqual(receipt.staged, { mode: 0o444, byteLength: f.emitted.length, sha256: digest(f.emitted) });
  assert.deepEqual(await bindFirstInstallPlatformSlot(f), receipt);
  assert.deepEqual(await readFile(join(f.stagingRoot, f.path)), f.emitted);
  assert.deepEqual(await readFile(join(f.originalRoot, f.path)), f.original);
  assert.deepEqual(inspectFirstInstallJavascript(f.emitted.toString('utf8'), f.path), []);
  await chmod(join(f.stagingRoot, f.path), 0o644);
  await writeFile(join(f.stagingRoot, f.path), Buffer.concat([f.emitted, Buffer.from('\n')]));
  await chmod(join(f.stagingRoot, f.path), 0o444);
  await assert.rejects(bindFirstInstallPlatformSlot(f), { code: 'FIRST_INSTALL_PLATFORM_BINDING_INVALID' });
});

test('platform source/mode/fixture drift and overlapping reviewed/staging trees fail before a slot write', linux, async (t) => {
  const f = await platformSlotFixture(t);
  for (const stagingRoot of [f.originalRoot, join(f.originalRoot, 'nested')]) {
    if (stagingRoot !== f.originalRoot) await mkdir(stagingRoot, { mode: 0o700 });
    await assert.rejects(bindFirstInstallPlatformSlot({ ...f, stagingRoot, create: true }), { code: 'FIRST_INSTALL_ORIGINAL_REFERENCE_REQUIRED' });
  }
  const before = await readFile(join(f.stagingRoot, f.path));
  await writeFile(join(f.stagingRoot, f.path), Buffer.concat([f.original, Buffer.from('\n')]));
  await assert.rejects(bindFirstInstallPlatformSlot({ ...f, create: true }), { code: 'FIRST_INSTALL_PLATFORM_BINDING_INVALID' });
  await writeFile(join(f.stagingRoot, f.path), before);
  await chmod(join(f.stagingRoot, f.path), 0o444);
  await assert.rejects(bindFirstInstallPlatformSlot({ ...f, create: true }), { code: 'FIRST_INSTALL_PLATFORM_BINDING_INVALID' });
  await chmod(join(f.stagingRoot, f.path), 0o644);
  await writeFile(join(f.originalRoot, f.fixturePath), "import './unsafe.js';\n" + f.emitted);
  await assert.rejects(bindFirstInstallPlatformSlot({ ...f, create: true }), { code: 'FIRST_INSTALL_PLATFORM_BINDING_INVALID' });
  assert.deepEqual(await readFile(join(f.stagingRoot, f.path)), before);
  await writeFile(join(f.originalRoot, f.fixturePath), f.emitted);
  await writeFile(join(f.originalRoot, f.path), Buffer.concat([f.original, Buffer.from('\n')]));
  await assert.rejects(bindFirstInstallPlatformSlot({ ...f, create: true }), { code: 'FIRST_INSTALL_PLATFORM_BINDING_INVALID' });
});

test('discovery parses actual emitted platform code, without suppressing another caller of stock index or Windows code', linux, async (t) => {
  const f = await platformSlotFixture(t);
  const emitted = await readFirstInstallDiscoveryJavascript({ originalRoot: f.originalRoot, controllerRoot: f.stagingRoot, path: f.path });
  assert.equal(emitted.emittedFrom, f.fixturePath);
  assert.equal(emitted.copiedSource.sha256, digest(f.original));
  assert.equal(digest(emitted.bytes), digest(f.emitted));
  assert.deepEqual(inspectFirstInstallJavascript(emitted.bytes.toString('utf8'), f.path), []);
  assert.ok(inspectFirstInstallJavascript(f.original.toString('utf8'), f.path).some((site) => site.specifier === './index.js'));
  for (const name of ['service-entrypoint-runtime.js', 'service-compatibility.js']) {
    const path = `native-control/src/${name}`;
    const source = await readFile(new URL(`../../${path}`, import.meta.url));
    await writeFile(join(f.stagingRoot, path), source);
    const inspected = await readFirstInstallDiscoveryJavascript({ originalRoot: f.originalRoot, controllerRoot: f.stagingRoot, path });
    assert.deepEqual(inspected.bytes, source);
    const loads = inspectFirstInstallJavascript(source.toString('utf8'), path);
    assert.ok(loads.some((site) => site.specifier === './service-platform-dependencies.js'));
    assert.ok(!loads.some((site) => ['./index.js', './service-windows-host.js', './foreground-native.js'].includes(site.specifier)));
  }
  const other = 'native-control/src/other-caller.js';
  const otherBytes = Buffer.from("import './index.js';\nimport './service-windows-host.js';\n");
  await writeFile(join(f.stagingRoot, other), otherBytes);
  const unchanged = await readFirstInstallDiscoveryJavascript({ originalRoot: f.originalRoot, controllerRoot: f.stagingRoot, path: other });
  assert.deepEqual(inspectFirstInstallJavascript(unchanged.bytes.toString('utf8'), other).map((site) => site.specifier),
    ['./index.js', './service-windows-host.js']);
});

async function realPackageFixture(t, name, target) {
  const root = await fixture(t), objects = [];
  const files = ['package.json', 'src/importer.js', `node_modules/${name}/package.json`, target];
  if (name === 'tar') files.push(`node_modules/tar/dist/${target.includes('/commonjs/') ? 'commonjs' : 'esm'}/package.json`);
  for (const [index, path] of files.entries()) {
    await mkdir(join(root, path, '..'), { recursive: true, mode: 0o700 });
    if (path === 'package.json') await writeFile(join(root, path), JSON.stringify({ name: 'offline-importer', type: 'module' }));
    else if (path === 'src/importer.js') await writeFile(join(root, path), '// inert importer identity only\n');
    else await copyFile(new URL(`../../${path}`, import.meta.url), join(root, path));
    const bytes = await readFile(join(root, path));
    objects.push({ id: `f${index}`, root: 'controller', path, kind: path.endsWith('.json') ? 'package-metadata' : 'javascript',
      byteLength: bytes.length, sha256: digest(bytes) });
  }
  return { root, objects, source: objects.find((object) => object.path === 'src/importer.js'),
    target: objects.find((object) => object.path === target) };
}
function packageAssertion(f, name, mechanism = 'import') {
  return { edge: { from: f.source.id, to: f.target.id, mechanism, specifier: name },
    entry: { mode: 'package-exact-file', root: 'controller', path: f.target.path }, aliases: [] };
}

for (const [name, path, mechanism] of [
  ['tar', 'node_modules/tar/dist/esm/index.min.js', 'import'],
  ['tar', 'node_modules/tar/dist/commonjs/index.min.js', 'require'],
  ['semver', 'node_modules/semver/index.js', 'import'],
  ['dotenv', 'node_modules/dotenv/lib/main.js', 'require'],
  ['@isaacs/fs-minipass', 'node_modules/@isaacs/fs-minipass/dist/esm/index.js', 'import'],
  ['@gjc-remote/shared', 'node_modules/@gjc-remote/shared/work-dir.js', 'import'],
]) {
  test(`offline fixed-conditions resolver selects actual maintained ${name} ${mechanism} bytes`, linux, async (t) => {
    const f = await realPackageFixture(t, name, path);
    const specifier = name === '@gjc-remote/shared' ? `${name}/work-dir.js` : name;
    const result = await verifyFirstInstallPackageRoute({ root: f.root, objects: f.objects, assertion: packageAssertion(f, specifier, mechanism) });
    assert.equal(result.path, path); assert.equal(result.sha256, f.target.sha256);
    assert.ok(result.metadataPaths.includes(`node_modules/${name}/package.json`));
  });
}

test('the controller shared wildcard is not selected by the historical application version', linux, async t => {
  const name = '@gjc-remote/shared';
  const f = await realPackageFixture(t, name, `node_modules/${name}/work-dir.js`);
  const metadata = f.objects.find(item => item.path === `node_modules/${name}/package.json`);
  const file = join(f.root, metadata.path);
  const original = JSON.parse(await readFile(file, 'utf8'));
  assert.equal(original.version, '0.4.0-rc.16');
  for (const version of ['0.4.0-rc.15', '0.4.0-rc.17']) {
    const bytes = Buffer.from(JSON.stringify({ ...original, version }));
    await writeFile(file, bytes);
    Object.assign(metadata, { byteLength: bytes.length, sha256: digest(bytes) });
    await assert.rejects(verifyFirstInstallPackageRoute({ root: f.root, objects: f.objects,
      assertion: packageAssertion(f, `${name}/work-dir.js`) }), incomplete);
  }
});

test('a nearer same-named package, wrong import/require condition or outside-root package alias cannot pass', linux, async (t) => {
  const nearer = await realPackageFixture(t, 'tar', 'node_modules/tar/dist/esm/index.min.js');
  await mkdir(join(nearer.root, 'src/node_modules/tar'), { recursive: true });
  const meta = 'src/node_modules/tar/package.json';
  await writeFile(join(nearer.root, meta), JSON.stringify({ name: 'tar', exports: './entry.js' }));
  await writeFile(join(nearer.root, 'src/node_modules/tar/entry.js'), 'export const changed = true;');
  nearer.objects.push({ id: 'nearer-metadata', root: 'controller', path: meta, kind: 'package-metadata' });
  await assert.rejects(verifyFirstInstallPackageRoute({ root: nearer.root, objects: nearer.objects, assertion: packageAssertion(nearer, 'tar') }), incomplete);
  const wrong = await realPackageFixture(t, 'tar', 'node_modules/tar/dist/esm/index.min.js');
  await mkdir(join(wrong.root, 'node_modules/tar/dist/commonjs'), { recursive: true });
  await copyFile(new URL('../../node_modules/tar/dist/commonjs/index.min.js', import.meta.url), join(wrong.root, 'node_modules/tar/dist/commonjs/index.min.js'));
  await assert.rejects(verifyFirstInstallPackageRoute({ root: wrong.root, objects: wrong.objects, assertion: packageAssertion(wrong, 'tar', 'require') }), incomplete);
  const outside = await fixture(t), f = await realPackageFixture(t, 'semver', 'node_modules/semver/index.js');
  await rm(join(f.root, 'node_modules/semver'), { recursive: true });
  await symlink(outside, join(f.root, 'node_modules/semver'));
  await assert.rejects(verifyFirstInstallPackageRoute({ root: f.root, objects: f.objects, assertion: packageAssertion(f, 'semver') }), incomplete);
});

test('CJS suffix probes choose the first actual file and reject a final same-path byte substitution', linux, async (t) => {
  const f = await realPackageFixture(t, 'semver', 'node_modules/semver/index.js');
  await writeFile(join(f.root, 'src/target.js'), 'module.exports = 1;');
  await writeFile(join(f.root, 'src/package.json'), JSON.stringify({ type: 'commonjs' }));
  const bytes = await readFile(join(f.root, 'src/target.js'));
  f.objects.push({ id: 'local', root: 'controller', path: 'src/target.js', kind: 'javascript', byteLength: bytes.length, sha256: digest(bytes) },
    { id: 'local-scope', root: 'controller', path: 'src/package.json', kind: 'package-metadata' });
  const assertion = { edge: { from: f.source.id, to: 'local', mechanism: 'require', specifier: './target' },
    entry: { mode: 'package-exact-file', root: 'controller', path: 'src/target.js' }, aliases: [] };
  assert.equal((await verifyFirstInstallPackageRoute({ root: f.root, objects: f.objects, assertion })).sha256, digest(bytes));
  await writeFile(join(f.root, 'src/target.js'), 'module.exports = 2;');
  await assert.rejects(verifyFirstInstallPackageRoute({ root: f.root, objects: f.objects, assertion }), incomplete);
});

// This fixture proves the complete DECLARED-MODEL validator is constructible.
// Inert synthetic H/addon bytes are never loaded and are not signed release
// evidence. The selected Node and its ordinary ELF dependencies are copied as
// data; no test result grants first-exec, native ABI or deployment authority.
async function completeDeclaredFixture(t) {
  const root = await fixture(t), roots = { controller: join(root, 'controller'), system: join(root, 'system') };
  for (const path of Object.values(roots)) await mkdir(path, { mode: 0o700 });
  await chmod(roots.controller, 0o755);
  const objects = [], records = new Map(), elf = [], javascript = [], edges = [], assertions = [];
  const add = async (id, scope, path, kind, bytes, mode = 0o644) => {
    await mkdir(dirname(join(roots[scope], path)), { recursive: true, mode: 0o700 });
    await writeFile(join(roots[scope], path), bytes, { mode });
    await chmod(join(roots[scope], path), mode);
    const object = { id, root: scope, path, kind };
    objects.push(object); records.set(id, { object, bytes: Buffer.from(bytes) });
    return object;
  };
  const route = (from, to, mechanism, specifier, mode, path = records.get(to).object.path) => {
    const edge = { from, to, mechanism, specifier };
    edges.push(edge); assertions.push({ edge, entry: { mode, root: records.get(to).object.root, path }, aliases: [] });
  };
  const nativePaths = {
    host: 'native-control/build/Release/service-status-host', bridge: 'native-control/build/Release/service-status-bridge.node',
    addon: 'native-control/build/Release/native_control.node',
  };
  for (const [id, path] of Object.entries(nativePaths)) {
    const bytes = elfImage(); if (id !== 'host') bytes.writeUInt16LE(3, 16);
    await add(id, 'controller', path, id === 'host' ? 'elf' : 'native-addon', bytes, 0o555);
  }
  const sources = {
    installer: ['native-control/src/service-entrypoint.js', "#!/usr/bin/env node\nimport './service-linux-status-bootstrap.js';\nimport './service-linux-host-state-executor.js';\n"],
    bootstrap: ['native-control/src/service-linux-status-bootstrap.js',
      "import { fileURLToPath } from 'node:url';\nimport './service-status-host-launch.js';\nimport './service-status-worker-entrypoint.js';\nimport './service-status-native-policy-binding.js';\nimport './service-platform-dependencies.js';\nimport './service-compatibility.js';\nfunction seed() { const module = { exports: {} }; const path = fileURLToPath(new URL('../build/Release/service-status-bridge.node', import.meta.url)); process.dlopen(module, path); }\n"],
    launcher: ['native-control/src/service-status-host-launch.js', "import { spawn } from 'node:child_process';\nspawn('/proc/self/fd/4', []);\nspawn('/proc/self/exe', []);\n"],
    worker: ['native-control/src/service-status-worker-entrypoint.js', "process.dlopen(module, '/proc/self/fd/5');\nprocess.dlopen(canonical, '/proc/self/fd/6');\n"],
    peer: ['native-control/test-fixtures/service-linux-install-peer.mjs', "import '../../bot/src/host-registry.js';\n"],
    registry: ['bot/src/host-registry.js', "import 'ws';\n"],
    'policy-binding': ['native-control/src/service-status-native-policy-binding.js', firstInstallPolicyBindingBytes().toString('utf8')],
    'platform-binding': ['native-control/src/service-platform-dependencies.js',
      (await readFile(new URL('../../native-control/test-fixtures/first-install-platform-dependencies.mjs', import.meta.url))).toString('utf8')],
    'account-lookup': ['native-control/src/service-compatibility.js',
      "import { execFileSync } from 'node:child_process';\nfunction read(roles) { return execFileSync('/usr/bin/getent', ['passwd', roles.daemon.value.slice(4)], { shell: false }); }\n"],
    executor: ['native-control/src/service-linux-host-state-executor.js',
      await readFile(new URL('../../native-control/src/service-linux-host-state-executor.js', import.meta.url), 'utf8')],
    config: ['native-control/src/service-linux-first-install-config.js', 'export function installRefusal() { throw Error(); }\n'],
    json: ['node_modules/@gjc-remote/shared/strict-json.js', 'export const parseCanonicalJsonBytes = JSON.parse, canonicalJsonBytes = JSON.stringify;\n'],
  };
  await add('shared-package', 'controller', 'node_modules/@gjc-remote/shared/package.json', 'package-metadata',
    Buffer.from('{"name":"@gjc-remote/shared","type":"module","exports":{"./strict-json":"./strict-json.js"}}'));
  // Static input only. Never execute the peer or its optional modules.
  const ws = new URL('../../node_modules/ws/', import.meta.url);
  const wsPath = 'bot/node_modules/ws/';
  await add('ws-package', 'controller', wsPath + 'package.json', 'package-metadata', await readFile(new URL('package.json', ws)));
  await copyFile(new URL('LICENSE', ws), join(roots.controller, wsPath, 'LICENSE'));
  sources.wrapper = [wsPath + 'wrapper.mjs', await readFile(new URL('wrapper.mjs', ws), 'utf8')];
  for (const name of await readdir(new URL('lib/', ws))) {
    let source = await readFile(new URL(`lib/${name}`, ws), 'utf8');
    if (name === 'buffer-util.js') source = source.split('/* istanbul ignore else  */\nif (!process.env.WS_NO_BUFFER_UTIL)')[0];
    if (name === 'validation.js') source = source.split('} /* istanbul ignore else  */ else if (!process.env.WS_NO_UTF_8_VALIDATE)')[0] + '}\n';
    sources[`ws-${name}`] = [wsPath + 'lib/' + name, source];
  }
  await mkdir(join(roots.controller, 'native-control/scripts'));
  await copyFile(new URL('../../native-control/scripts/install-linux.sh', import.meta.url), join(roots.controller, 'native-control/scripts/install-linux.sh'));
  await add('state', 'controller', statePath, 'elf', elfImage(), 0o555);
  await add('package', 'controller', 'native-control/package.json', 'package-metadata', Buffer.from('{"type":"module"}'), 0o444);
  for (const [id, [path, source]] of Object.entries(sources)) await add(id, 'controller', path, 'javascript', Buffer.from(source), id === 'installer' ? 0o555 : 0o644);
  for (const [id, path] of [
    ['manifest', 'native-control/controller-metadata/native-control.manifest.json'],
    ['signature', 'native-control/controller-metadata/native-control.manifest.json.sig'],
    ['canonical-policy', 'native-control/controller-keys/canonical-policy.json'],
    ['private-policy', 'native-control/controller-keys/service-status-native-policy.json'],
    ['private-manifest', 'native-control/controller-metadata/service-status-native.manifest.json'],
    ['private-signature', 'native-control/controller-metadata/service-status-native.manifest.json.sig'],
    ['specification', 'native-control/src/service-status-code-specification.json'],
  ]) await add(id, 'controller', path, 'package-metadata', Buffer.from('{}'), 0o444);
  await add('env', 'system', 'usr/bin/env', 'elf', elfImage(), 0o555);
  await add('command', 'system', 'usr/bin/systemctl', 'elf', elfImage(), 0o555);
  await add('getent', 'system', 'usr/bin/getent', 'elf', elfImage(), 0o555);
  await add('bun', 'controller', 'runtime/bin/bun', 'elf', elfImage(), 0o555);
  await add('node', 'controller', 'runtime/bin/node', 'elf', await readFile(await realpath(process.execPath)), 0o555);
  await mkdir(join(roots.controller, 'runtime/lib'), { recursive: true });
  const bySystemPath = new Map();
  const pending = ['host', 'bridge', 'addon', 'env', 'command', 'getent', 'bun', 'node', 'state'];
  let nextLibrary = 0;
  const systemElf = async (path, source) => {
    if (bySystemPath.has(path)) return bySystemPath.get(path);
    const id = `library-${nextLibrary++}`;
    await add(id, 'system', path, 'elf', await readFile(await realpath(source)), 0o555);
    bySystemPath.set(path, id); pending.push(id); return id;
  };
  while (pending.length) {
    const id = pending.shift(), { object, bytes } = records.get(id), observed = inspectFirstInstallElf(bytes);
    const item = { object: id, sha256: digest(bytes), interpreter: null, needed: [], rpath: observed.rpath, runpath: observed.runpath, runtimeLoads: [] };
    if (observed.interpreter) {
      item.interpreter = await systemElf(observed.interpreter.slice(1), observed.interpreter);
      route(id, item.interpreter, 'interpreter', observed.interpreter, 'absolute-system');
    }
    for (const name of observed.needed) {
      let source;
      for (const path of ['/lib/x86_64-linux-gnu', '/usr/lib/x86_64-linux-gnu', '/lib', '/usr/lib']) {
        try { source = await realpath(join(path, name)); break; } catch (error) { if (error.code !== 'ENOENT') throw error; }
      }
      assert.ok(source, `the selected Node's ${name} must already exist on the test host`);
      const destination = `lib/x86_64-linux-gnu/${name}`;
      const library = await systemElf(destination, source);
      item.needed.push({ name, object: library }); route(id, library, 'dependency', `/${destination}`, 'absolute-system');
    }
    elf.push(item);
  }
  for (const [id, [path, source]] of Object.entries(sources)) {
    const loads = inspectFirstInstallJavascript(source, path).map((site) => {
      let target;
      if (site.specifier?.startsWith('./')) {
        const name = posix.join(posix.dirname(path), site.specifier);
        target = Object.keys(sources).find((candidate) => [name, `${name}.js`].includes(sources[candidate][0]));
      }
      else target = { [stateCommand]: 'state', '@gjc-remote/shared/strict-json': 'json', ws: 'wrapper', '../../bot/src/host-registry.js': 'registry',
        '../build/Release/service-status-bridge.node': 'bridge', '/proc/self/fd/4': 'host',
        '/proc/self/fd/5': 'bridge', '/proc/self/fd/6': 'addon', '/proc/self/exe': 'node', '/usr/bin/getent': 'getent' }[site.specifier];
      if (target && !edges.some((edge) => edge.from === id && edge.specifier === site.specifier)) route(id, target,
        ['import', 'require'].includes(site.loader) ? site.loader : ['spawn', 'spawnSync', 'execFileSync'].includes(site.loader) ? 'exec' : 'dlopen', site.specifier,
        ['import', 'require'].includes(site.loader) ? 'package-exact-file' : target === 'state' ? 'fixed-controller-executable' :
        site.definitionOffset !== undefined ? 'initial-seed' : site.specifier === '/proc/self/exe' ? 'current-node' :
          site.specifier.startsWith('/proc/') ? 'inherited-image' : site.argumentsProfile ? 'absolute-system' : 'module-relative');
      return { ...site, targets: target ? [target] : [] };
    });
    javascript.push({ object: id, sha256: digest(Buffer.from(source)), loads });
  }
  route('installer', 'env', 'interpreter', '/usr/bin/env', 'absolute-system');
  route('host', 'command', 'exec', '/usr/bin/systemctl', 'absolute-system');
  const bin = { root: 'controller', path: 'node_modules/.bin/gjc-remote-service', target: '../../native-control/src/service-entrypoint.js' };
  await mkdir(join(roots.controller, 'node_modules/.bin'), { recursive: true });
  await symlink(bin.target, join(roots.controller, bin.path));
  const specification = {
    schemaVersion: 1, kind: 'gjc-first-install-complete-load-specification', nodeVersion: FIRST_INSTALL_FIXED.nodeVersion,
    inventory: { schemaVersion: 2, kind: 'gjc-remote-controller-private-code-inventory', purpose: 'linux-status-controller-private',
      target: { platform: 'linux', architecture: 'x64' }, controllerRelease: { sourceCommit: 'a'.repeat(40) },
      objects: objects.sort((a, b) => utf8Compare(a.id, b.id)), actors: { bootstrap: 'bootstrap', worker: 'worker', host: 'host', command: 'command' },
      bridge: 'bridge', nativeAddon: { addon: 'addon', manifest: 'manifest', signature: 'signature' },
      loadEdges: edges.sort(compareControllerLoadEdges), profileRequirements: ['complete-first-exec-closure'],
      loadPathAssertions: assertions.sort((a, b) => compareControllerLoadEdges(a.edge, b.edge)) },
    aliases: [bin], javascript, elf, entrypoints: { bin, env: 'env', node: 'node', bun: 'bun', installer: 'installer', bootstrap: 'bootstrap', worker: 'worker', peer: 'peer' },
    dataFiles: [{ root: 'controller', path: wsPath + 'LICENSE', reason: 'non-loadable-data' }], loaderNamespace: FIRST_INSTALL_LOADER,
  };
  const parsed = parseFirstInstallLoadSpecification(canonicalJsonBytes(specification));
  for (const entry of await inventoryFirstInstallTree(roots.controller, [bin])) {
    if (entry.kind === 'directory') await chmod(join(roots.controller, entry.path), 0o755);
  }
  const tree = { controller: await inventoryFirstInstallTree(roots.controller, [bin]), system: await inventoryFirstInstallTree(roots.system) };
  return { roots, specification: parsed, tree };
}

test('a full controlled declared-load specification validates without claiming execution or approval; undeclared sites and FD changes refuse',
  { skip: linux.skip || process.versions.node !== FIRST_INSTALL_FIXED.nodeVersion ? 'requires the selected Linux x64 Node 26.12.1 ELF' : false }, async (t) => {
    const f = await completeDeclaredFixture(t);
    const { loadPathAssertions, ...graph } = f.specification.inventory;
    graph.objects = graph.objects.map((object) => ({ ...object, byteLength: 1, sha256: '0'.repeat(64) }));
    assert.throws(() => validateControllerInventory(graph), { code: 'SERVICE_STATUS_CONTROLLER_INVENTORY_INVALID' });
    assert.equal(validateFirstInstallGraph(graph, f.specification.entrypoints), graph);
    assert.throws(() => validateFirstInstallGraph(graph, { ...f.specification.entrypoints, peer: 'installer' }));
    assert.throws(() => validateFirstInstallGraph({ ...graph, objects: [...graph.objects,
      { ...graph.objects[0], id: 'zzorphan', path: 'orphan.js', kind: 'javascript' }] }, f.specification.entrypoints));
    const evidence = await verifyFirstInstallDeclaredLoads(f.roots, f.specification, f.tree);
    const inaccessible = (error) => error.code === incomplete.code && error.missing.includes('controller-access-mode');
    await chmod(f.roots.controller, 0o700);
    await assert.rejects(verifyFirstInstallDeclaredLoads(f.roots, f.specification, f.tree), inaccessible);
    await chmod(f.roots.controller, 0o755);
    for (const [path, mode] of [['runtime', 0o700], ['bot/src', 0o750], ['bot/src/host-registry.js', 0o600],
      ['native-control/test-fixtures/service-linux-install-peer.mjs', 0o640], ['native-control', 0o777]]) {
      const invalid = structuredClone(f.tree);
      const item = invalid.controller.find((entry) => entry.path === path);
      item.mode = mode;
      await assert.rejects(verifyFirstInstallDeclaredLoads(f.roots, f.specification, invalid), inaccessible);
    }
    const malformed = structuredClone(f.specification);
    malformed.inventory.loadPathAssertions.find(({ edge }) => edge.to === 'env').entry.mode = 'unknown-mode';
    assert.throws(() => parseFirstInstallLoadSpecification(canonicalJsonBytes(malformed)), incomplete);
    const bare = structuredClone(f.specification);
    bare.inventory.loadPathAssertions.find(({ edge }) => edge.specifier === 'ws').entry.mode = 'module-relative';
    assert.throws(() => parseFirstInstallLoadSpecification(canonicalJsonBytes(bare)), incomplete);
    const wrongMode = structuredClone(f.tree);
    wrongMode.controller.find((item) => item.path === 'native-control/src/service-entrypoint.js').mode = 0o755;
    await assert.rejects(verifyFirstInstallDeclaredLoads(f.roots, f.specification, wrongMode),
      (error) => error.missing.includes('protected-executable-mode'));
    // A writable collector costs the installation its startup evidence. At 0444
    // this inert entry gets past the mode check and is refused as unlisted.
    for (const [mode, reason] of [[0o644, 'protected-package-mode'], [0o444, 'unlisted-tree-file']]) {
      const collector = structuredClone(f.tree);
      collector.controller.push({ ...collector.controller.find((item) => item.path === 'native-control/package.json'),
        path: 'native-control/scripts/observe-linux-first-install-process.mjs', mode });
      await assert.rejects(verifyFirstInstallDeclaredLoads(f.roots, f.specification, collector),
        (error) => error.missing.includes(reason));
    }
    const invented = structuredClone(f.specification);
    invented.elf.find((item) => item.object === 'state').runtimeLoads.push('node');
    await assert.rejects(verifyFirstInstallDeclaredLoads(f.roots, invented, f.tree),
      (error) => error.missing.includes('unsupported-elf-runtime-load'));
    assert.equal(evidence.kind, 'complete-declared-load-specification');
    assert.equal(evidence.enforcement, 'direct-reviewed-copy-v1');
    assert.equal(evidence.independentFirstExecAuthority, false);
    assert.equal(evidence.initialSeed.firstExecAuthority, false);
    assert.equal(evidence.javascriptSemanticExhaustiveness, 'not-established-by-static-load-inventory');
    assert.equal(evidence.inheritedImages.length, 4);
    assert.equal(evidence.fixedCommands[0].executable, '/usr/bin/getent');
    assert.equal(evidence.fixedCommands[0].unrestrictedSubprocessClosure, false);
    assert.equal(evidence.fixedCommands.find((item) => item.executable === stateCommand).sha256, digest(elfImage()));
    assert.deepEqual(evidence.osTrust, { profile: 'linux-x64-administered-os-v1', liveSystemVerified: false,
      referenceSha256: digest(canonicalJsonBytes(f.tree.system)) });
    assert.equal(evidence.launcher.sha256, digest(await readFile(join(f.roots.controller, evidence.launcher.path))));
    const stale = { ...f.specification, loaderNamespace: { kind: 'linux-x64-glibc-closed-roots-v1', environment: 'closed',
      cache: 'absent', preload: 'absent', hardwareCapabilities: 'absent' } };
    assert.throws(() => parseFirstInstallLoadSpecification(canonicalJsonBytes(stale)), incomplete);
    const misplaced = structuredClone(f.specification);
    misplaced.inventory.objects.find((object) => object.id === 'state').root = 'system';
    await assert.rejects(verifyFirstInstallDeclaredLoads(f.roots, misplaced, f.tree), incomplete);
    const omitted = structuredClone(f.tree);
    omitted.controller = omitted.controller.filter((file) => file.path !== 'bot/node_modules/ws/LICENSE');
    await assert.rejects(verifyFirstInstallDeclaredLoads(f.roots, f.specification, omitted),
      (error) => error.missing.includes('flag-free-peer-package'));
    const redirected = structuredClone(f.specification);
    redirected.javascript.find((item) => item.object === 'registry').loads[0].targets = ['json'];
    await assert.rejects(verifyFirstInstallDeclaredLoads(f.roots, redirected, f.tree), incomplete);
    const altered = structuredClone(f.specification);
    altered.javascript.find((item) => item.object === 'worker').loads[0].specifier = '/proc/self/fd/7';
    await assert.rejects(verifyFirstInstallDeclaredLoads(f.roots, altered, f.tree), incomplete);
    const unlisted = structuredClone(f.specification);
    unlisted.javascript.find((item) => item.object === 'worker').loads.pop();
    await assert.rejects(verifyFirstInstallDeclaredLoads(f.roots, unlisted, f.tree), incomplete);
    const changedArguments = structuredClone(f.specification);
    changedArguments.javascript.find((item) => item.object === 'account-lookup').loads.find((site) => site.argumentsProfile).argumentsProfile.selector = 'caller-controlled';
    await assert.rejects(verifyFirstInstallDeclaredLoads(f.roots, changedArguments, f.tree), incomplete);
    await chmod(join(f.roots.controller, statePath), 0o755);
    await writeFile(join(f.roots.controller, statePath), Buffer.from('substituted'));
    await assert.rejects(verifyFirstInstallDeclaredLoads(f.roots, f.specification, f.tree), incomplete);
    await writeFile(join(f.roots.controller, evidence.launcher.path), Buffer.from('exit 0'));
    await assert.rejects(verifyFirstInstallDeclaredLoads(f.roots, f.specification, f.tree),
      (error) => error.missing.includes('fixed-bash-launcher'));
  });

async function controllerSigned(contract = controllerNativeContract) {
  const packageBytes = await readFile(new URL('../../native-control/package.json', import.meta.url));
  const addonBytes = Buffer.from('inert controller verifier input, never loaded');
  const key = generateKeyPairSync('ed25519');
  const manifestBytes = canonicalJsonBytes({ ...contract, package: '@gjc-remote/native-control', version: '2.1.0',
    platform: 'linux', arch: 'x64', addon: 'native_control.node', sha256: digest(addonBytes) });
  const policyBytes = canonicalJsonBytes({ schemaVersion: 1, purpose: 'gjc.first-install.controller-native-policy/v1', authorizedPurpose: CONTROLLER_NATIVE_PURPOSE,
    platform: 'linux', architecture: 'x64', sourceTreeSha256: 'a'.repeat(64), keys: [{ keyId: 'same-id-is-not-same-purpose', algorithm: 'ed25519',
      publicKeySpki: key.publicKey.export({ type: 'spki', format: 'der' }).toString('base64') }] });
  const signature = { schemaVersion: 1, purpose: CONTROLLER_NATIVE_PURPOSE, platform: 'linux', architecture: 'x64',
    keyId: 'same-id-is-not-same-purpose', algorithm: 'ed25519', signature: '' };
  signature.signature = sign(null, controllerNativeSignaturePreimage(manifestBytes, policyBytes, signature), key.privateKey).toString('base64');
  return { manifestBytes, policyBytes, signatureBytes: canonicalJsonBytes(signature), packageBytes, addonBytes };
}

test('retained controller FD graph rejects stale sites before reading any image or policy', linux, async (t) => {
  const controllerRoot = await fixture(t);
  const path = 'native-control/src/service-linux-first-install-adapter.js';
  const reviewed = new URL(`../../${path}`, import.meta.url);
  const source = await readFile(reviewed, 'utf8');
  const site = inspectFirstInstallJavascript(source, path).find((item) => item.verifiedSourceFd);
  const copy = join(controllerRoot, path);
  await mkdir(dirname(copy), { recursive: true, mode: 0o700 });
  await copyFile(reviewed, copy);
  const mode = (await lstat(reviewed)).mode & 0o777;
  await chmod(copy, mode);
  const inspect = (candidate) => verifyFirstInstallControllerFdRoute({ controllerRoot, site: candidate, commitments: {} });
  await assert.rejects(inspect(site), { code: 'FIRST_INSTALL_INPUT_INVALID' }, 'the genuine site reaches commitment validation');
  for (const key of ['offset', 'callbackOffset', 'verifierOffset']) {
    const stale = structuredClone(site);
    stale.verifiedSourceFd[key] += 1;
    await assert.rejects(inspect(stale), incomplete);
  }
  await assert.rejects(inspect({ ...site, offset: site.offset + 1 }), incomplete);
  await assert.rejects(inspect({ ...site, definitionOffset: site.offset }), incomplete);
  await assert.rejects(inspect({ ...site, verifiedSourceFd: { ...site.verifiedSourceFd, runtimeSameObjectProof: true } }), incomplete);
  await chmod(copy, mode ^ 0o200);
  await assert.rejects(inspect(site), incomplete);
  await chmod(copy, 0o644);
  const substituted = source.replace('consume_install_v3', 'write_service_artifact_batch_v2');
  assert.notEqual(substituted, source);
  await writeFile(copy, substituted);
  await chmod(copy, mode);
  await assert.rejects(inspect({ ...site, verifiedSourceFd: { ...site.verifiedSourceFd, sourceSha256: digest(substituted) } }), incomplete);
});

test('verified-source FD route binds actual candidate addon bytes and independent controller policy without loading an image', linux, async (t) => {
  const root = await fixture(t), input = await controllerSigned();
  const sourcePath = 'native-control/src/service-linux-first-install-adapter.js';
  const source = await readFile(new URL(`../../${sourcePath}`, import.meta.url));
  const site = inspectFirstInstallJavascript(source.toString('utf8'), sourcePath).find((item) => item.verifiedSourceFd);
  const paths = {
    addon: 'native-control/build/Release/native_control.node',
    manifest: 'native-control/controller-metadata/native-control.manifest.json',
    signature: 'native-control/controller-metadata/native-control.manifest.json.sig',
    policy: 'native-control/controller-keys/canonical-policy.json', package: 'native-control/package.json',
  };
  const buffers = { addon: input.addonBytes, manifest: input.manifestBytes, signature: input.signatureBytes,
    policy: input.policyBytes, package: input.packageBytes };
  const commitments = {};
  for (const [name, path] of Object.entries(paths)) {
    await mkdir(dirname(join(root, path)), { recursive: true, mode: 0o700 });
    await writeFile(join(root, path), buffers[name], { mode: 0o444 });
    await chmod(join(root, path), name === 'addon' ? 0o555 : 0o444);
    commitments[name] = { byteLength: buffers[name].length, sha256: digest(buffers[name]) };
  }
  await mkdir(dirname(join(root, sourcePath)), { recursive: true, mode: 0o700 });
  const reviewedMode = Number((await lstat(new URL(`../../${sourcePath}`, import.meta.url))).mode & 0o777);
  await writeFile(join(root, sourcePath), source, { mode: reviewedMode });
  await chmod(join(root, sourcePath), reviewedMode);
  const checked = await verifyFirstInstallControllerFdRoute({ controllerRoot: root, site, commitments });
  assert.equal(checked.kind, 'verified-controller-source-fd');
  assert.equal(checked.target.sha256, digest(input.addonBytes));
  assert.equal(checked.policy.sha256, digest(input.policyBytes));
  assert.equal(checked.controllerManifestSha256, digest(input.manifestBytes));
  assert.equal(checked.inheritedDescriptor, false);
  assert.equal(checked.runtimeSameObjectProof, false);
  assert.equal(checked.executionApproval, false);
  const changedSite = structuredClone(site);
  changedSite.verifiedSourceFd.target = 'native-control/build/Release/service-status-bridge.node';
  await assert.rejects(verifyFirstInstallControllerFdRoute({ controllerRoot: root, site: changedSite, commitments }), incomplete);
  await chmod(join(root, paths.addon), 0o444);
  await assert.rejects(verifyFirstInstallControllerFdRoute({ controllerRoot: root, site, commitments }), incomplete);
  const changedBytes = Buffer.from(input.addonBytes); changedBytes[0] ^= 1;
  await chmod(join(root, paths.addon), 0o644); await writeFile(join(root, paths.addon), changedBytes);
  await chmod(join(root, paths.addon), 0o555);
  await assert.rejects(verifyFirstInstallControllerFdRoute({ controllerRoot: root, site, commitments }), incomplete);
  const newlyMeasured = { ...commitments, addon: { byteLength: changedBytes.length, sha256: digest(changedBytes) } };
  await assert.rejects(verifyFirstInstallControllerFdRoute({ controllerRoot: root, site, commitments: newlyMeasured }),
    { code: 'FIRST_INSTALL_CONTROLLER_PROVENANCE_INVALID' }, 'a fresh measurement cannot replace the signed addon digest');
  await chmod(join(root, paths.addon), 0o644); await writeFile(join(root, paths.addon), input.addonBytes);
  await chmod(join(root, paths.addon), 0o555);
  const wrongPurpose = canonicalJsonBytes({ ...JSON.parse(input.signatureBytes), purpose: 'gjc.service-status.private-native/v1' });
  await chmod(join(root, paths.signature), 0o644); await writeFile(join(root, paths.signature), wrongPurpose);
  await chmod(join(root, paths.signature), 0o444);
  await assert.rejects(verifyFirstInstallControllerFdRoute({ controllerRoot: root, site,
    commitments: { ...commitments, signature: { byteLength: wrongPurpose.length, sha256: digest(wrongPurpose) } } }),
  { code: 'FIRST_INSTALL_CONTROLLER_PROVENANCE_INVALID' });
});

test('controller-only provenance binds actual addon bytes, source tree, policy, manifest and target; cross-purpose substitution fails', async () => {
  const input = await controllerSigned();
  const checked = verifyControllerNativeBuildManifest(input);
  assert.equal(checked.activation, 'not-authorized'); assert.equal(checked.purpose, CONTROLLER_NATIVE_PURPOSE);
  assert.equal(checked.addonSha256, digest(input.addonBytes));
  const policy = JSON.parse(input.policyBytes);
  for (const keys of [[], [...policy.keys, ...policy.keys]]) {
    assert.throws(() => controllerNativeSignaturePreimage(input.manifestBytes, canonicalJsonBytes({ ...policy, keys }),
      JSON.parse(input.signatureBytes)), { code: 'FIRST_INSTALL_CONTROLLER_PROVENANCE_INVALID' });
  }
  for (const altered of [
    { ...input, addonBytes: Buffer.from('different') },
    { ...input, signatureBytes: canonicalJsonBytes({ ...JSON.parse(input.signatureBytes), purpose: 'gjc.service-status.private-native/v1' }) },
    { ...input, signatureBytes: canonicalJsonBytes({ ...JSON.parse(input.signatureBytes), architecture: 'arm64' }) },
    { ...input, policyBytes: canonicalJsonBytes({ ...JSON.parse(input.policyBytes), sourceTreeSha256: 'b'.repeat(64) }) },
    { ...input, manifestBytes: canonicalJsonBytes({ ...JSON.parse(input.manifestBytes), napi: 9 }) },
  ]) assert.throws(() => verifyControllerNativeBuildManifest(altered), { code: 'FIRST_INSTALL_CONTROLLER_PROVENANCE_INVALID' });
  assert.throws(() => verifyPinnedNativeBuildManifest({ manifestBytes: input.manifestBytes,
    signatureBytes: input.signatureBytes, packageBytes: input.packageBytes, bundledTrustBytes: input.policyBytes,
    platform: 'linux', architecture: 'x64' }), { code: 'NATIVE_PROVENANCE_MANIFEST_INVALID' });
  const stock = await controllerSigned({ contractVersion: 5, contractRevision, napi: 8, capabilities, capabilitySignatures });
  assert.throws(() => verifyControllerNativeBuildManifest(stock), { code: 'FIRST_INSTALL_CONTROLLER_PROVENANCE_INVALID' });
  assert.throws(() => verifyPinnedNativeBuildManifest({ manifestBytes: stock.manifestBytes,
    signatureBytes: stock.signatureBytes, packageBytes: stock.packageBytes, bundledTrustBytes: stock.policyBytes,
    platform: 'linux', architecture: 'x64' }), { code: 'NATIVE_PROVENANCE_SIGNATURE_INVALID' });
});

test('offline signing prerequisite binds the measured controller build and exact contract', () => {
  const addon = Buffer.from('inert controller');
  const receipt = { kind: 'linux-x64-install-controller', addonSha256: digest(addon),
    contractSha256: digest(canonicalJsonBytes(controllerNativeContract)) };
  const bytes = canonicalJsonBytes(receipt);
  checkControllerBuildMeasurement(bytes, addon);
  const refused = { code: 'FIRST_INSTALL_CONTROLLER_PROVENANCE_INVALID' };
  assert.throws(() => checkControllerBuildMeasurement(bytes, Buffer.from('other')), refused);
  for (const change of [{ contractSha256: '0'.repeat(64) }, { kind: 'stock' }, { extra: true }]) {
    assert.throws(() => checkControllerBuildMeasurement(canonicalJsonBytes({ ...receipt, ...change }), addon), refused);
  }
});

test('controller V3 appends only the private session ABI to unchanged stock signatures', () => {
  assert.deepEqual(controllerNativeContract, {
    contractVersion: 5, contractRevision: 3, napi: 8, controllerSessionVersion: 3,
    controllerDurability: 'syncfs-v2',
    capabilities: [...capabilities, 'begin_install_v3', 'consume_install_v3', 'seal_install_v3', 'publish_install_v3', 'close_install_v3'],
    capabilitySignatures: { ...capabilitySignatures,
      begin_install_v3: ['originalRoot', 'artifactLock', 'binding'],
      consume_install_v3: ['session', 'frame'],
      seal_install_v3: ['session', 'directoryHandle', 'expectedIdentity'],
      publish_install_v3: ['session', 'destinationHandle', 'intentBinding'],
      close_install_v3: ['session'] },
  });
});

test('even correctly signed inert controller manifests require the exact session contract', async () => {
  const oldPublish = ['sourceDirectoryHandle', 'destinationParentHandle', 'name', 'expectedSourceAndDeadline', 'artifactLockHandle'];
  const oldBatch = { write_service_artifact_batch_v2: ['parentHandle', 'frame', 'artifactLockHandle'] };
  const old = await controllerSigned({ contractVersion: 5, contractRevision, napi: 8,
    controllerBatchVersion: 2, controllerDurability: 'syncfs-v1', capabilities: [...capabilities, 'write_service_artifact_batch_v2'],
    capabilitySignatures: { ...capabilitySignatures, publish_service_directory_no_replace: oldPublish, ...oldBatch } });
  assert.throws(() => verifyControllerNativeBuildManifest(old), { code: 'FIRST_INSTALL_CONTROLLER_PROVENANCE_INVALID' });
  const { controllerDurability, ...priorController } = controllerNativeContract;
  const prior = await controllerSigned(priorController);
  assert.throws(() => verifyControllerNativeBuildManifest(prior), { code: 'FIRST_INSTALL_CONTROLLER_PROVENANCE_INVALID' });
  for (const change of [
    { controllerDurability: 'syncfs-v1' }, { controllerBatchVersion: 2 },
    { contractRevision: contractRevision + 1 }, { controllerSessionVersion: 2 }, { extra: true },
    { capabilities: [...controllerNativeContract.capabilities, 'write_service_artifact_batch_v2'],
      capabilitySignatures: { ...oldBatch, ...controllerNativeContract.capabilitySignatures } },
    { capabilities }, { capabilitySignatures },
    { capabilitySignatures: { ...controllerNativeContract.capabilitySignatures,
      publish_service_directory_no_replace: oldPublish } },
    { capabilitySignatures: { ...controllerNativeContract.capabilitySignatures,
      consume_install_v3: ['frame', 'session'] } },
  ]) {
    const input = await controllerSigned({ ...controllerNativeContract, ...change });
    assert.throws(() => verifyControllerNativeBuildManifest(input), { code: 'FIRST_INSTALL_CONTROLLER_PROVENANCE_INVALID' });
  }
});

test('non-Linux or root entry cannot reach preparation and the offline source has no guest/service dispatcher', async () => {
  if (process.platform !== 'linux' || process.getuid?.() === 0) await assert.rejects(runFirstInstallOffline(['prepare', '--inputs', '/not-read', '--output', '/not-written']),
    { code: 'FIRST_INSTALL_NONROOT_LINUX_REQUIRED' });
  for (const name of ['../verify-linux-first-install.mjs', '../linux-first-install-stage.mjs']) {
    const source = await readFile(new URL(name, import.meta.url), 'utf8');
    assert.doesNotMatch(source, /from ['"]node:child_process['"]|spawnSync\(|execFileSync\(|wsl\.exe|pidfd_send_signal|systemctl ['"]stop/);
  }
});
