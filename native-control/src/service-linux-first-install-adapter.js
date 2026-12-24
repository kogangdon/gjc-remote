// Only the reviewed guest copy selects this composition. Consent, independent
// review and final copy verification precede execution; the local attempt record
// correlates that launch and cannot authenticate our own first instruction.
import { createHash } from 'node:crypto';
import { constants, openSync, closeSync, fstatSync, lstatSync, readSync, readFileSync, realpathSync } from 'node:fs';
import { dirname } from 'node:path';
import { types } from 'node:util';
import { parseCanonicalJsonBytes, parseStrictJsonBytes } from '@gjc-remote/shared/strict-json';
import { serviceConfigurationFingerprint } from '@gjc-remote/shared/service-lifecycle-envelope';
import { assertControllerNativeExports, verifyControllerNativeBuildManifest } from './service-controller-native-provenance.js';
import { createServiceNativeFactory } from './service-native.js';
import { createLinuxFirstInstallCompatibility } from './service-compatibility.js';
import { createLinuxHostStatePreparerInternal } from './service-linux-host-state.js';
import { runFixedLinuxHostStateHelper } from './service-linux-host-state-executor.js';
import { createLinuxFirstInstallWitnessTransport } from './service-linux-install-observation.js';
import { createLinuxInstallPeerClient, createLinuxInstallWitness } from './service-linux-install-witness.js';
import { FIRST_INSTALL_MANIFEST } from './service-linux-install-candidate.js';
import { FIRST_INSTALL_NETWORK } from './service-linux-first-install-scope.js';
import { bindLinuxFirstInstallRequest, CONTROLLER_ROOT, FIRST_INSTALL_KEY, FIRST_INSTALL_TARGET,
  GENERATION_ROOT, installRefusal } from './service-linux-first-install-config.js';

export const LINUX_FIRST_INSTALL_ADAPTER_PATHS = Object.freeze({
  generation: GENERATION_ROOT,
  controller: CONTROLLER_ROOT,
  launch: '/etc/gjc-first-install/g003-first-install-v1/install-attempt/launch.json',
  candidate: `${GENERATION_ROOT}/candidate.json`,
  bin: `${CONTROLLER_ROOT}/node_modules/.bin/gjc-remote-service`,
  addon: `${CONTROLLER_ROOT}/native-control/build/Release/native_control.node`,
  package: `${CONTROLLER_ROOT}/native-control/package.json`,
  manifest: `${CONTROLLER_ROOT}/native-control/controller-metadata/native-control.manifest.json`,
  signature: `${CONTROLLER_ROOT}/native-control/controller-metadata/native-control.manifest.json.sig`,
  policy: `${CONTROLLER_ROOT}/native-control/controller-keys/canonical-policy.json`,
  node: `${CONTROLLER_ROOT}/runtime/bin/node`,
  entrypoint: `${CONTROLLER_ROOT}/native-control/src/service-entrypoint.js`,
  peerSocket: '/run/gjc-first-install/peer/registry.sock',
  peerKey: '/etc/gjc-first-install/g003-first-install-v1/installer-ipc.key',
});

const candidateLimits = { maxBytes: 16 * 1024 * 1024, maxDepth: 32, maxNodes: 500000 };
const guest = 'gjc-issue240-first-install';
const roles = Object.fromEntries(Object.entries({ management: 1000, bot: 999, recovery: 995, daemon: 997, system: 0 })
  .map(([role, uid]) => [role, { kind: 'uid', value: `uid:${uid}` }]));
const ROLE_KEYS = ['management', 'bot', 'recovery', 'daemon', 'system'];
const CONTROLLER_FILES = ['manifest', 'policy', 'signature', 'package', 'addon'];
const HASH = /^[a-f0-9]{64}$/;
const BOOT = /^linux:[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const UINT = /^(?:0|[1-9][0-9]{0,19})$/;
const ENVIRONMENT = Object.freeze({
  PATH: `${CONTROLLER_ROOT}/runtime/bin:${CONTROLLER_ROOT}/node_modules/.bin`,
  HOME: '/nonexistent', LANG: 'C', LC_ALL: 'C', TZ: 'UTC',
});
const source = Object.freeze({ kind: 'offline',
  applicationManifestPath: `${GENERATION_ROOT}/release/gjc-remote-service-linux-x64.manifest.json`,
  applicationSignaturePath: `${GENERATION_ROOT}/gjc-remote-service-linux-x64.manifest.json.sig`,
  applicationArchivePath: `${GENERATION_ROOT}/release/gjc-remote-service-0.4.0-rc.15-linux-x64.tar.gz`,
});
const configuration = Object.freeze({ runtimePath: `${CONTROLLER_ROOT}/runtime/bin/bun`,
  workingDirectory: '/var/lib/gjc-first-install/work', homeDirectory: '/var/lib/gjc-first-install/home',
  logDirectory: '/var/log/gjc-first-install' });
const expected = Object.freeze({ serviceGeneration: 0, resourceProof: null, applicationSequenceFloor: 0 });
const digest = (value) => createHash('sha256').update(value).digest('hex');
const hash = (value) => typeof value === 'string' && value.length === 64 && HASH.test(value);
function deny(code = 'SERVICE_UNSUPPORTED', ambiguous = false) { throw installRefusal(code, 0, ambiguous); }
function data(value, keys) {
  if (value === null || typeof value !== 'object' || types.isProxy(value) ||
      Object.getPrototypeOf(value) !== Object.prototype || Reflect.ownKeys(value).length !== keys.length) deny();
  const copy = {};
  for (const key of keys) {
    const field = Object.getOwnPropertyDescriptor(value, key);
    if (!field?.enumerable || !Object.hasOwn(field, 'value')) deny();
    copy[key] = field.value;
  }
  return copy;
}
function own(value, key) {
  if (value === null || (typeof value !== 'object' && typeof value !== 'function') || types.isProxy(value)) return undefined;
  const field = Object.getOwnPropertyDescriptor(value, key);
  return field && Object.hasOwn(field, 'value') ? field.value : undefined;
}
function frozen(value) {
  for (const item of Object.values(value)) if (item !== null && typeof item === 'object') frozen(item);
  return Object.freeze(value);
}
function decimal(value, nonzero = false) {
  return typeof value === 'string' && value.length <= 20 && !/[^0-9]/.test(value) && UINT.test(value) &&
    BigInt(value) <= (1n << 64n) - 1n && (!nonzero || value !== '0');
}
function id(value) { return Number.isSafeInteger(value) && value > 0 && value <= 0x7fffffff; }
function commitment(value, maximum) {
  const result = data(value, ['byteLength', 'sha256']);
  if (!Number.isSafeInteger(result.byteLength) || result.byteLength < 1 || result.byteLength > maximum ||
      !hash(result.sha256)) deny();
  return Object.freeze(result);
}

/** Non-effectful fixed binding data, shared with the pre-acquisition frontend. */
export function snapshotLinuxFirstInstallAdapterBindingInternal(value) {
  const binding = data(value, ['schemaVersion', 'guest', 'generation', 'manifestFingerprint',
    'environmentSha256', 'runtimeSha256', 'scopeFingerprint', 'roles', 'managementGid', 'peerUid', 'peerUrl']);
  const roles = data(binding.roles, ROLE_KEYS);
  for (const role of ROLE_KEYS) {
    roles[role] = data(roles[role], ['kind', 'value']);
    if (roles[role].kind !== 'uid' || typeof roles[role].value !== 'string' ||
        !/^uid:(?:0|[1-9][0-9]{0,9})$/.test(roles[role].value) || Number(roles[role].value.slice(4)) > 0x7fffffff) deny();
  }
  binding.roles = roles;
  if (!hash(binding.generation) ||
      ['environmentSha256', 'runtimeSha256', 'scopeFingerprint'].some((key) => !hash(binding[key])) ||
      binding.manifestFingerprint !== FIRST_INSTALL_MANIFEST || !id(binding.managementGid) || !id(binding.peerUid) ||
      typeof binding.peerUrl !== 'string' || binding.peerUrl.length > 128) deny();
  try { bindLinuxFirstInstallRequest(binding, { schemaVersion: 1, target: FIRST_INSTALL_TARGET, roles,
    source, configuration, expected }); } catch { deny(); }
  return frozen(binding);
}

/** Pure build-time data normalization. This never establishes deployment authority. */
export function snapshotLinuxFirstInstallAdapterFixtureInternal(value) {
  const fixture = data(value, ['schemaVersion', 'binding', 'controller', 'installer', 'peer']);
  if (fixture.schemaVersion !== 1) deny();
  const binding = snapshotLinuxFirstInstallAdapterBindingInternal(fixture.binding);
  const controller = data(fixture.controller, [...CONTROLLER_FILES, 'sourceTreeSha256', 'signingKeyFingerprint']);
  for (const name of CONTROLLER_FILES) controller[name] = commitment(controller[name], name === 'addon' ? 16 * 1024 * 1024 :
    name === 'signature' ? 16384 : 1024 * 1024);
  if (!hash(controller.sourceTreeSha256) || !hash(controller.signingKeyFingerprint)) deny();
  const installer = data(fixture.installer, ['node', 'entrypoint']);
  installer.node = commitment(installer.node, 512 * 1024 * 1024);
  installer.entrypoint = commitment(installer.entrypoint, 1024 * 1024);
  const peer = data(fixture.peer, ['gid', 'daemonGid']);
  if (!id(peer.gid) || !id(peer.daemonGid)) deny();
  return frozen({ schemaVersion: 1, binding, controller, installer, peer });
}

// Per-launch correlation is not embedded in the immutable offline candidate.
export function snapshotLinuxFirstInstallLaunchInternal(value, inputFixture) {
  const fixture = snapshotLinuxFirstInstallAdapterFixtureInternal(inputFixture);
  const launch = data(value, ['networkProfile', 'installer', 'peerProcess']);
  if (launch.networkProfile !== FIRST_INSTALL_NETWORK) deny();
  const installer = data(launch.installer, ['pid', 'startTime', 'bootId']);
  if (!id(installer.pid) || !decimal(installer.startTime, true) || typeof installer.bootId !== 'string' ||
      installer.bootId.length !== 42 || !BOOT.test(installer.bootId)) deny();
  const peerProcess = data(launch.peerProcess, ['pid', 'startTime', 'bootId', 'executableSha256', 'netns']);
  peerProcess.netns = data(peerProcess.netns, ['device', 'inode']);
  if (!id(peerProcess.pid) || peerProcess.pid === installer.pid ||
      !decimal(peerProcess.startTime, true) || peerProcess.bootId !== installer.bootId ||
      typeof peerProcess.executableSha256 !== 'string' || peerProcess.executableSha256 !== fixture.installer.node.sha256 ||
      !decimal(peerProcess.netns.device) || !decimal(peerProcess.netns.inode, true)) deny();
  return frozen({ networkProfile: launch.networkProfile, installer, peerProcess });
}

function sameFile(left, right) {
  return ['dev', 'ino', 'mode', 'uid', 'gid', 'nlink', 'size', 'mtimeNs', 'ctimeNs'].every((key) => left[key] === right[key]);
}
function protectedParents(path) {
  for (let parent = dirname(path); ; parent = dirname(parent)) {
    const facts = lstatSync(parent, { bigint: true });
    if (!facts.isDirectory() || facts.uid !== 0n || facts.gid !== 0n || (facts.mode & 0o022n) !== 0n) deny('SERVICE_ACCESS_DENIED');
    if (parent === '/') break;
  }
}
function protectedFile(path, mode, maximum, action) {
  protectedParents(path);
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = fstatSync(fd, { bigint: true });
    if (!before.isFile() || before.nlink !== 1n || before.uid !== 0n || before.gid !== 0n ||
        (before.mode & 0o7777n) !== mode || before.size < 1n || before.size > BigInt(maximum)) deny('SERVICE_ACCESS_DENIED');
    const bytes = Buffer.alloc(Number(before.size));
    let at = 0;
    while (at < bytes.length) {
      const count = readSync(fd, bytes, at, bytes.length - at, at);
      if (count === 0) deny('SERVICE_STALE');
      at += count;
    }
    if (readSync(fd, Buffer.alloc(1), 0, 1, bytes.length) !== 0 ||
        !sameFile(before, fstatSync(fd, { bigint: true })) || !sameFile(before, lstatSync(path, { bigint: true }))) deny('SERVICE_STALE');
    const result = action(bytes, fd);
    if (!sameFile(before, fstatSync(fd, { bigint: true })) || !sameFile(before, lstatSync(path, { bigint: true }))) deny('SERVICE_STALE');
    return result;
  } finally {
    try { closeSync(fd); } catch { deny('SERVICE_IO_FAILED', true); }
  }
}
function matchesBytes(bytes, expectedCommitment) {
  if (bytes.length !== expectedCommitment.byteLength || digest(bytes) !== expectedCommitment.sha256) deny('SERVICE_STALE');
}
function requireInstallInvocation() {
  if (process.platform !== 'linux' || process.arch !== 'x64' || process.execArgv.length !== 0 ||
      process.argv.length !== 3 || process.argv[0] !== process.execPath || process.argv[1] !== LINUX_FIRST_INSTALL_ADAPTER_PATHS.bin ||
      process.argv[2] !== 'install' || process.execPath !== LINUX_FIRST_INSTALL_ADAPTER_PATHS.node ||
      process.getuid() !== 0 || process.geteuid() !== 0 || process.getgid() !== 0 || process.getegid() !== 0 ||
      process.getgroups().some((gid) => gid !== 0) || process.cwd() !== '/' ||
      Object.keys(process.env).length !== Object.keys(ENVIRONMENT).length ||
      Object.entries(ENVIRONMENT).some(([key, value]) => process.env[key] !== value)) deny('SERVICE_ACCESS_DENIED');
}
function processCorrelation(launch) {
  requireInstallInvocation();
  if (process.pid !== launch.installer.pid) deny('SERVICE_ACCESS_DENIED');
  const stat = readFileSync('/proc/self/stat', 'utf8');
  if (stat.length > 16384 || !stat.startsWith(`${process.pid} (`)) deny('SERVICE_ACCESS_DENIED');
  const status = readFileSync('/proc/self/status', 'utf8');
  if (status.length > 32768 || !/^Uid:[ \t]+0[ \t]+0[ \t]+0[ \t]+0$/m.test(status) ||
      !/^Gid:[ \t]+0[ \t]+0[ \t]+0[ \t]+0$/m.test(status)) deny('SERVICE_ACCESS_DENIED');
  const end = stat.lastIndexOf(') ');
  const fields = stat.slice(end + 2).trim().split(' ');
  if (end < 0 || fields.length < 20 || fields[19] !== launch.installer.startTime ||
      `linux:${readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim()}` !== launch.installer.bootId ||
      realpathSync(process.execPath) !== LINUX_FIRST_INSTALL_ADAPTER_PATHS.node ||
      realpathSync(process.argv[1]) !== LINUX_FIRST_INSTALL_ADAPTER_PATHS.entrypoint) deny('SERVICE_ACCESS_DENIED');
}
function loadController(fixture) {
  for (const [name, mode] of [['node', 0o555n], ['entrypoint', 0o555n]]) {
    protectedFile(LINUX_FIRST_INSTALL_ADAPTER_PATHS[name], mode, fixture.installer[name].byteLength,
      (bytes) => matchesBytes(bytes, fixture.installer[name]));
  }
  const metadata = {};
  for (const name of ['manifest', 'policy', 'signature', 'package']) {
    metadata[`${name}Bytes`] = protectedFile(LINUX_FIRST_INSTALL_ADAPTER_PATHS[name], 0o444n,
      fixture.controller[name].byteLength, (bytes) => { matchesBytes(bytes, fixture.controller[name]); return bytes; });
  }
  return protectedFile(LINUX_FIRST_INSTALL_ADAPTER_PATHS.addon, 0o555n, fixture.controller.addon.byteLength, (addonBytes, fd) => {
    matchesBytes(addonBytes, fixture.controller.addon);
    const checked = verifyControllerNativeBuildManifest({ ...metadata, addonBytes });
    if (checked.sourceTreeSha256 !== fixture.controller.sourceTreeSha256 ||
        checked.signingKeyFingerprint !== fixture.controller.signingKeyFingerprint ||
        checked.addonSha256 !== fixture.controller.addon.sha256 || checked.policySha256 !== fixture.controller.policy.sha256 ||
        checked.manifestSha256 !== fixture.controller.manifest.sha256) deny('SERVICE_ACCESS_DENIED');
    const module = { exports: {} };
    process.dlopen(module, `/proc/self/fd/${fd}`); // The verified SAME open object, never a pathname reopen.
    const addon = module.exports;
    assertControllerNativeExports(addon);
    const installSession = Object.freeze({
      begin: addon.begin_install_v3,
      consume: addon.consume_install_v3,
      seal: addon.seal_install_v3,
      publish: addon.publish_install_v3,
      close: addon.close_install_v3,
    });
    const native = createServiceNativeFactory(() => addon)({ roles: fixture.binding.roles });
    return Object.freeze({ native, installSession });
  });
}
function checkPeerSocket(peerUid, peerGid) {
  protectedParents('/run/gjc-first-install/peer');
  const directory = lstatSync('/run/gjc-first-install/peer', { bigint: true });
  const socket = lstatSync(LINUX_FIRST_INSTALL_ADAPTER_PATHS.peerSocket, { bigint: true });
  if (!directory.isDirectory() || directory.uid !== BigInt(peerUid) || directory.gid !== BigInt(peerGid) ||
      (directory.mode & 0o7777n) !== 0o700n || !socket.isSocket() || socket.uid !== BigInt(peerUid) ||
      socket.gid !== BigInt(peerGid) || (socket.mode & 0o7777n) !== 0o600n) deny('SERVICE_PENDING');
}
function readPeerKey() {
  let key = null;
  try {
    protectedFile(LINUX_FIRST_INSTALL_ADAPTER_PATHS.peerKey, 0o600n, 32, (bytes) => {
      try {
        if (bytes.length !== 32) deny('SERVICE_PENDING');
        key = Buffer.from(bytes);
      } finally { bytes.fill(0); }
    });
    return key;
  } catch (error) {
    key?.fill(0);
    throw error;
  }
}
function witnessTransport(fixture, launch) {
  return createLinuxFirstInstallWitnessTransport({ peerProcess: launch.peerProcess,
    peerGid: fixture.peer.gid, daemonGid: fixture.peer.daemonGid });
}
function deferredWitness(fixture, launch, binding) {
  const transport = witnessTransport(fixture, launch);
  let attempted = false, closed = false, channel = null, witness = null, retirement = null;
  const retire = () => {
    if (retirement !== null) return retirement;
    closed = true;
    const ownedWitness = witness, ownedChannel = channel;
    witness = null;
    channel = null;
    retirement = (async () => {
      let failed = false;
      try { await ownedWitness?.close(); } catch { failed = true; }
      try { await ownedChannel?.close(); } catch { failed = true; }
      if (failed) deny('SERVICE_MANUAL_CLEANUP', true);
    })();
    return retirement;
  };
  return Object.freeze({
    async arm(info) {
      if (attempted || closed) deny('SERVICE_PENDING');
      attempted = true;
      let key = null;
      try {
        if (info?.release?.applicationManifestFingerprint !== FIRST_INSTALL_MANIFEST ||
            info.request?.target?.hostId !== FIRST_INSTALL_TARGET.hostId || info.session?.serviceKey !== FIRST_INSTALL_KEY ||
            !hash(info.planned?.trial?.resourceFingerprint) || !hash(info.restartArmedResourceFingerprint) ||
            info.restartArmedResourceFingerprint === info.planned.trial.resourceFingerprint ||
            info.daemonImage?.sha256 !== binding.runtimeSha256 || typeof info.captureTrialEvidence !== 'function') deny('SERVICE_PENDING');
        bindLinuxFirstInstallRequest(fixture.binding, info.request);
        checkPeerSocket(binding.peerUid, fixture.peer.gid);
        key = readPeerKey();
        channel = transport.open({ binding, info }); // Retain ownership before validating the returned channel.
        if (!channel || typeof channel.close !== 'function' || typeof channel.captureTrialEvidence !== 'function' ||
            typeof channel.captureSocketEvidence !== 'function' || channel.peerIdentity?.uid !== binding.peerUid) deny('SERVICE_PENDING');
        const peerClient = createLinuxInstallPeerClient({ socketPath: LINUX_FIRST_INSTALL_ADAPTER_PATHS.peerSocket, key });
        witness = createLinuxInstallWitness({ peerClient,
          binding: { unitName: `gjc-remote-daemon@${binding.serviceKey}.service`, daemonUid: Number(binding.roles.daemon.value.slice(4)),
            peerIdentity: channel.peerIdentity, releaseFingerprint: info.release.applicationManifestFingerprint,
            configurationFingerprint: serviceConfigurationFingerprint(info.request.configuration, { component: 'daemon', platform: 'linux' }),
            resourceFingerprint: info.planned.trial.resourceFingerprint,
            restartArmedResourceFingerprint: info.restartArmedResourceFingerprint, daemonImage: info.daemonImage },
          captureTrialEvidence: (trial, query) => channel.captureTrialEvidence(trial, query),
          captureSocketEvidence: (query) => channel.captureSocketEvidence(query),
        });
        const armedWitness = witness;
        await armedWitness.arm();
        if (closed || witness !== armedWitness) deny('SERVICE_PENDING');
      } catch (error) {
        await retire();
        if (own(error, 'ambiguous') === true) deny('SERVICE_MANUAL_CLEANUP', true);
        deny('SERVICE_PENDING');
      } finally { key?.fill(0); }
    },
    observeApplication(trial) { if (closed || witness === null) deny('SERVICE_PENDING'); return witness.observeApplication(trial); },
    revalidate(trial, phase) { if (closed || witness === null) deny('SERVICE_PENDING'); return witness.revalidate(trial, phase); },
    startupObservation() { return closed || witness === null ? null : witness.startupObservation(); },
    close: retire,
  });
}

function acquire(fixture, launch) {
  try {
    processCorrelation(launch);
    const binding = bindLinuxFirstInstallRequest(fixture.binding, { schemaVersion: 1, target: FIRST_INSTALL_TARGET,
      roles: fixture.binding.roles, source, configuration, expected });
    // Verify Node before running the same-UID collector. Never inspect another
    // UID's /proc as root. This probe cannot capture trials; arm observes anew.
    protectedFile(LINUX_FIRST_INSTALL_ADAPTER_PATHS.node, 0o555n, fixture.installer.node.byteLength,
      (bytes) => matchesBytes(bytes, fixture.installer.node));
    try {
      witnessTransport(fixture, launch).open({ binding, info: { captureTrialEvidence: deny } }).close();
    } catch { return null; }
    const { native, installSession } = loadController(fixture);
    return Object.freeze({ binding: fixture.binding, native, installSession,
      compatibility: createLinuxFirstInstallCompatibility({ native }),
      witness: deferredWitness(fixture, launch, binding),
      prepareHostState: createLinuxHostStatePreparerInternal({ runFixedHelper: runFixedLinuxHostStateHelper }),
    });
  } catch (error) {
    if (own(error, 'code') === 'SERVICE_IO_FAILED' && own(error, 'ambiguous') === true) deny('SERVICE_IO_FAILED', true);
    deny();
  }
}

function readAttempt() {
  const path = LINUX_FIRST_INSTALL_ADAPTER_PATHS.launch;
  const directory = lstatSync(dirname(path), { bigint: true });
  if (!directory.isDirectory() || (directory.mode & 0o7777n) !== 0o700n) deny();
  return protectedFile(path, 0o400n, 4096, (bytes) => {
    if (bytes.subarray(-2).toString('latin1') !== '}\n') deny();
    const record = data(parseStrictJsonBytes(bytes, { maxBytes: 4096, maxDepth: 6, maxNodes: 64 }),
      ['schemaVersion', 'profile', 'networkProfile', 'copySha256', 'candidateSha256', 'scopeFingerprint', 'environmentSha256', 'installer', 'peerProcess']);
    if (record.schemaVersion !== 1 || record.profile !== 'direct-reviewed-copy-v1' ||
        record.networkProfile !== FIRST_INSTALL_NETWORK ||
        !hash(record.copySha256) || !hash(record.candidateSha256) || !hash(record.scopeFingerprint) ||
        !hash(record.environmentSha256)) deny();
    record.peerProcess = data(record.peerProcess, ['pid', 'startTime', 'bootId', 'netns']);
    return record;
  });
}

function readFixture(record) {
  const paths = LINUX_FIRST_INSTALL_ADAPTER_PATHS;
  const receipt = protectedFile(paths.candidate, 0o444n, candidateLimits.maxBytes, (bytes) => {
    if (digest(bytes) !== record.candidateSha256) deny();
    return parseCanonicalJsonBytes(bytes, candidateLimits);
  });
  if (receipt.schemaVersion !== 1 || receipt.kind !== 'gjc-first-install-unapproved-candidate' || receipt.approved !== false ||
      receipt.evidenceProfile !== 'linux-package-v3' ||
      receipt.fixed.guest !== guest || receipt.fixed.generationPath !== GENERATION_ROOT ||
      receipt.fixed.platform !== 'linux' || receipt.fixed.architecture !== 'x64' ||
      receipt.release.applicationFingerprint !== FIRST_INSTALL_MANIFEST || !Array.isArray(receipt.tree.controller)) deny();
  function file(path, mode) {
    const relative = path.slice(CONTROLLER_ROOT.length + 1);
    const matches = receipt.tree.controller.filter((item) => item.path === relative);
    if (matches.length !== 1 || matches[0].kind !== 'file' || matches[0].mode !== mode || matches[0].target !== null) deny();
    const { byteLength, sha256 } = matches[0];
    return { byteLength, sha256 };
  }
  const controller = Object.fromEntries(CONTROLLER_FILES.map((name) => [name, file(paths[name], name === 'addon' ? 0o555 : 0o444)]));
  controller.sourceTreeSha256 = receipt.reviewedTreeSha256;
  controller.signingKeyFingerprint = protectedFile(paths.policy, 0o444n, 1024 * 1024, (bytes) => {
    matchesBytes(bytes, controller.policy);
    const policy = parseCanonicalJsonBytes(bytes, { maxBytes: 1024 * 1024, maxDepth: 16, maxNodes: 10000 });
    if (policy.sourceTreeSha256 !== receipt.reviewedTreeSha256 || !Array.isArray(policy.keys) || policy.keys.length !== 1 ||
        typeof policy.keys[0].publicKeySpki !== 'string') deny();
    // loadController validates the complete policy, key and signature before dlopen.
    return digest(Buffer.from(policy.keys[0].publicKeySpki, 'base64'));
  });
  const runtime = commitment(file(configuration.runtimePath, 0o555), 512 * 1024 * 1024);
  return snapshotLinuxFirstInstallAdapterFixtureInternal({ schemaVersion: 1,
    binding: { schemaVersion: 1, guest, generation: record.candidateSha256, manifestFingerprint: FIRST_INSTALL_MANIFEST,
      environmentSha256: record.environmentSha256, runtimeSha256: runtime.sha256, scopeFingerprint: record.scopeFingerprint,
      roles, managementGid: 1000, peerUid: 999, peerUrl: 'ws://127.0.0.1:13791' },
    controller, installer: { node: file(paths.node, 0o555), entrypoint: file(paths.entrypoint, 0o555) },
    peer: { gid: 989, daemonGid: 988 } });
}

let selected = false;
export function selectReviewedLinuxFirstInstallationInternal() {
  if (arguments.length !== 0 || selected) return null;
  try {
    requireInstallInvocation();
    selected = true;
    const record = readAttempt();
    processCorrelation(record);
    const fixture = readFixture(record);
    const launch = snapshotLinuxFirstInstallLaunchInternal({ networkProfile: record.networkProfile, installer: record.installer,
      peerProcess: { ...record.peerProcess, executableSha256: fixture.installer.node.sha256 } }, fixture);
    let used = false;
    return Object.freeze({ binding: fixture.binding, acquire() {
      if (arguments.length !== 0 || used) return null;
      used = true;
      return acquire(fixture, launch);
    } });
  } catch (error) {
    if (own(error, 'code') === 'SERVICE_IO_FAILED' && own(error, 'ambiguous') === true) deny('SERVICE_IO_FAILED', true);
    return null;
  }
}
