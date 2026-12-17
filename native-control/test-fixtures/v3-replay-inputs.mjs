// Non-operational Linux replay only. No product imports until the caller has
// installed the confined JS/native boundaries and explicitly calls bind().
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { basename, dirname } from 'node:path/posix';
import { canonicalJsonBytes, canonicalJsonHash, parseCanonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { validateApplicationDeploymentManifest, validateDeploymentSignature } from '@gjc-remote/shared/deployment-envelope';
import { serviceConfigurationFingerprint, serviceKeyForTarget, serviceRolesFingerprint } from '@gjc-remote/shared/service-lifecycle-envelope';

const { closeSync, constants, fchmodSync, fstatSync, lstatSync, mkdirSync, mkdtempSync,
  openSync, readFileSync, readSync, realpathSync, writeFileSync } = fs;
const flags = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
const bigint = { bigint: true };
const BASE = '/tmp/issue240-v3.dOLVdnYf';
const OFFLINE = '/home/gjc-status-test/.cache/first-install.vlXABKRl/offline';
const G = '/opt/gjc-first-install/g003-first-install-v1';
const archiveSha = '6c4fd377c178a2c474e2196fb6bfe827739dbbe0a383f336441e9678562bed7d';
const manifestFingerprint = '7fcce1e7e07fcd4e06ff2ba74c6cec3990d10431ea65692575f9bdfb4b499b2e';
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const source = Object.freeze({ kind: 'offline',
  applicationManifestPath: `${G}/release/gjc-remote-service-linux-x64.manifest.json`,
  applicationSignaturePath: `${G}/gjc-remote-service-linux-x64.manifest.json.sig`,
  applicationArchivePath: `${G}/release/gjc-remote-service-0.4.0-rc.15-linux-x64.tar.gz` });
const configuration = Object.freeze({ runtimePath: `${G}/controller/runtime/bin/bun`,
  workingDirectory: '/var/lib/gjc-first-install/work', homeDirectory: '/var/lib/gjc-first-install/home',
  logDirectory: '/var/log/gjc-first-install' });
const hostPath = '/var/lib/gjc-remote/host-state';
// Keep the premeasured daemon anchor outside the fresh CONTROL parent
// until the lifecycle has bootstrapped and witnessed that parent itself.
const seedHost = '/var/lib/gjc-first-install/host-state';
const accounts = [['system', 'root', 0, 0, '/root'], ['management', 'management', 1000, 1000, '/home/management'],
  ['bot', 'bot', 999, 989, '/home/bot'], ['daemon', 'gjc-daemon', 997, 988, configuration.homeDirectory],
  ['recovery', 'recovery', 995, 987, '/home/recovery']];
const roles = Object.freeze(Object.fromEntries(accounts.map(([role, , uid]) =>
  [role, Object.freeze({ kind: 'uid', value: `uid:${uid}` })])));

function mount(fd) {
  const match = /^mnt_id:\s*(\d+)$/m.exec(readFileSync(`/proc/self/fdinfo/${fd}`, 'ascii'));
  assert(match);
  return match[1];
}

function same(before, after) {
  for (const key of ['dev', 'ino', 'uid', 'gid', 'mode']) assert.equal(before[key], after[key], key);
}

// Start from a fixed canonical anchor and retain each parent until all named
// checks have completed. Never mkdir recursively through unknown components.
function directory(path, mode, parent, visit) {
  const fd = openSync(path, flags | constants.O_DIRECTORY);
  try {
    const stat = fstatSync(fd, bigint);
    assert.equal(stat.uid, 1000n);
    assert.equal(Number(stat.mode & 0o7777n), mode);
    same(stat, lstatSync(path, bigint));
    const id = mount(fd);
    if (parent) {
      assert.equal(stat.dev, parent.stat.dev);
      assert.equal(id, parent.id);
    }
    const result = visit({ path: `/proc/self/fd/${fd}`, stat, id });
    same(stat, fstatSync(fd, bigint));
    same(stat, lstatSync(path, bigint));
    assert.equal(id, mount(fd));
    return result;
  } finally { closeSync(fd); }
}

function publicInput(parent, logical, maximum) {
  const path = `/proc/self/fd/${parent}/${basename(logical)}`;
  const fd = openSync(path, flags);
  try {
    const stat = fstatSync(fd, bigint);
    assert(stat.isFile() && stat.nlink === 1n && stat.size > 0n && stat.size <= BigInt(maximum));
    assert.equal(mount(fd), mount(parent));
    const bytes = Buffer.allocUnsafe(Number(stat.size));
    for (let at = 0; at < bytes.length;) {
      const count = readSync(fd, bytes, at, bytes.length - at, at);
      assert(count > 0);
      at += count;
    }
    for (const after of [fstatSync(fd, bigint), lstatSync(path, bigint)]) {
      same(stat, after);
      for (const key of ['nlink', 'size', 'mtimeNs', 'ctimeNs']) assert.equal(stat[key], after[key]);
    }
    return bytes;
  } finally { closeSync(fd); }
}

function loadInputs() {
  assert.equal(realpathSync.native(OFFLINE), OFFLINE);
  const fd = openSync(OFFLINE, flags | constants.O_DIRECTORY);
  try {
    same(fstatSync(fd, bigint), lstatSync(OFFLINE, bigint));
    const manifestBytes = publicInput(fd, source.applicationManifestPath, 1024 * 1024);
    const manifest = parseCanonicalJsonBytes(manifestBytes, { maxBytes: 1024 * 1024, maxDepth: 32, maxNodes: 100000 });
    validateApplicationDeploymentManifest(manifest);
    assert.equal(manifest.manifestFingerprint, manifestFingerprint);
    assert.equal(manifest.archive.sha256, archiveSha);
    const signature = publicInput(fd, source.applicationSignaturePath, 8192);
    validateDeploymentSignature(parseCanonicalJsonBytes(signature, { maxBytes: 8192, maxDepth: 8, maxNodes: 64 }), 'application', manifest);
    // Structural pinning here does not replace the candidate's signature check.
    const archive = publicInput(fd, source.applicationArchivePath, manifest.archive.byteLength);
    assert.equal(archive.length, manifest.archive.byteLength);
    assert.equal(hash(archive), archiveSha);
    same(fstatSync(fd, bigint), lstatSync(OFFLINE, bigint));
    return { manifest, files: [[source.applicationManifestPath, manifestBytes],
      [source.applicationSignaturePath, signature], [source.applicationArchivePath, archive]] };
  } finally { closeSync(fd); }
}

function seed(outer, files) {
  const held = new Map([['', outer]]);
  const dirs = [['/rootfs', 0o755], ...['/opt', '/offline', '/etc', '/etc/gjc-remote', '/etc/gjc-first-install',
    '/etc/gjc-first-install/g003-first-install-v1', '/opt/gjc-first-install', G, `${G}/release`,
    `${G}/controller`, `${G}/controller/runtime`, `${G}/controller/runtime/bin`, '/var', '/var/lib',
    '/var/lib/gjc-first-install', '/var/log', '/home'].map(path => [`/rootfs${path}`, 0o755]),
    ...[...accounts.map(row => row[4]), configuration.workingDirectory, configuration.logDirectory, seedHost]
      .map(path => [`/rootfs${path}`, 0o700])];
  function create(index) {
    if (index < dirs.length) {
      const [name, mode] = dirs[index];
      const parent = held.get(index ? dirname(name) : '');
      const path = `${parent.path}/${basename(name)}`;
      mkdirSync(path, { mode });
      // A restrictive umask must not silently change the inner anchor modes.
      if (mode === 0o755) {
        const fd = openSync(path, flags | constants.O_DIRECTORY);
        try {
          assert.equal(mount(fd), parent.id);
          assert.equal(fstatSync(fd, bigint).uid, 1000n);
          fchmodSync(fd, mode);
        } finally { closeSync(fd); }
      }
      return directory(path, mode, parent, child => {
        held.set(name, child);
        return create(index + 1);
      });
    }
    for (const [logical, bytes, mode] of files) {
      const parent = held.get(`/rootfs${dirname(logical)}`);
      const path = `${parent.path}/${basename(logical)}`;
      const fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
      try {
        assert.equal(mount(fd), parent.id);
        writeFileSync(fd, bytes);
        fchmodSync(fd, mode);
        const stat = fstatSync(fd, bigint);
        same(stat, lstatSync(path, bigint));
        assert(stat.isFile() && stat.uid === 1000n && stat.nlink === 1n && stat.size === BigInt(Buffer.byteLength(bytes)));
        assert.equal(Number(stat.mode & 0o7777n), mode);
      } finally { closeSync(fd); }
    }
    return held.get(`/rootfs${seedHost}`).stat;
  }
  return create(0);
}

export async function prepareInputs(base, offline) {
  assert(process.platform === 'linux' && process.arch === 'x64' && process.getuid() === 1000 && process.geteuid() === 1000);
  assert.equal(base, BASE);
  assert.equal(offline, OFFLINE);
  assert.equal(realpathSync.native(base), base);
  return directory(base, 0o700, null, anchor => {
    const { manifest, files } = loadInputs();
    const target = Object.freeze({ component: 'daemon', hostId: 'gjc-first-install-daemon' });
    const serviceKey = serviceKeyForTarget(target);
    const request = Object.freeze({ schemaVersion: 1, target, roles, source, configuration,
      expected: Object.freeze({ serviceGeneration: 0, resourceProof: null, applicationSequenceFloor: 0 }) });
    const peerUrl = 'ws://127.0.0.1:13791';
    const env = `HOST_ID=${target.hostId}\nHOST_LABEL=replay\nHOST_TOKEN=${'0'.repeat(64)}\nBOT_WS_URL=${peerUrl}\nGJC_SHUTDOWN_TIMEOUT_MS=15000\n`;
    const runtime = 'inert replay data; not a runtime\n';
    const { homeDirectory, workingDirectory } = configuration;
    const configRoot = `${homeDirectory}/.gjc`;
    const profileRoot = `${configRoot}/agent`;
    const rootPaths = { homeDirectory, workDirs: [workingDirectory], nativeWorkspaceRoots: [], configRoot, profileRoot,
      dataRoot: configRoot, stateRoot: configRoot, cacheRoot: configRoot, agentDataRoot: profileRoot,
      agentStateRoot: profileRoot, agentCacheRoot: profileRoot, hostStateRoot: hostPath,
      projectRoots: [`${workingDirectory}/.gjc`, '/var/lib/gjc-first-install/.gjc', '/var/lib/.gjc', '/var/.gjc', '/.gjc'] };
    const scope = { schemaVersion: 1, kind: 'linux-service-state-scope', serviceKey, rootPaths,
      rolesFingerprint: serviceRolesFingerprint(roles, 'linux'),
      configurationFingerprint: serviceConfigurationFingerprint(configuration, { component: 'daemon', platform: 'linux' }),
      sdk: { installationRoot: `/opt/gjc-remote/releases/${archiveSha}`, packageVersion: '0.20.0',
        lockIntegrity: 'sha512-KX6PHYl0ZKj7RDSAO7NdbyoQCzu7X3k/yBV9DOJnio8h77WE+38A8IEUR/H5ylFMpJKomjn8jZyC5qWWJbLnow==',
        sdkExternalStateContractFingerprint: manifest.compatibility.roles.daemon.sdkExternalStateContractFingerprint } };
    const scopeFingerprint = canonicalJsonHash(scope);
    const binding = Object.freeze({ generation: hash('synthetic replay generation'), roles, managementGid: 1000,
      peerUid: 999, peerUrl, scopeFingerprint, environmentSha256: hash(env), runtimeSha256: hash(runtime),
      target, serviceKey, source, configuration });
    const passwd = accounts.map(([, name, uid, gid, home]) => `${name}:x:${uid}:${gid}::${home}:/usr/sbin/nologin\n`).join('');
    const group = accounts.map(([, name, , gid]) => `${name}:x:${gid}:\n`).join('');
    const trial = mkdtempSync(`${anchor.path}/run-`);
    const root = `${base}/${basename(trial)}`;
    const stat = directory(trial, 0o700, anchor, outer => {
      same(outer.stat, lstatSync(root, bigint));
      return seed(outer, [...files.flatMap(([path, bytes]) => [[path, bytes, 0o444], [`/offline/${basename(path)}`, bytes, 0o444]]),
        ['/etc/passwd', passwd, 0o644], ['/etc/group', group, 0o644], [configuration.runtimePath, runtime, 0o444],
        [`/etc/gjc-remote/daemon-${serviceKey}.env`, env, 0o600],
        ['/etc/gjc-first-install/g003-first-install-v1/service-authority.json', canonicalJsonBytes({ ...scope, scopeFingerprint }), 0o644]]);
    });
    // Fixture-only mkdir and no-replace move, no production helper. Native
    // compatibility checks the seeded logical owner against the retained inode.
    const hostState = Object.freeze({ path: hostPath, device: String(stat.dev), inode: String(stat.ino),
      mode: Number(stat.mode), owner: roles.daemon.value, writes: 2, ambiguous: false,
      cleanup: Object.freeze({ temporary: 'absent', descriptors: 'closed' }) });
    async function bind() {
      const { bindLinuxFirstInstallRequest } = await import('../src/service-linux-first-install-config.js');
      const { resolveLinuxSdkStatePaths } = await import('../src/service-compatibility.js');
      const bound = bindLinuxFirstInstallRequest({ ...binding, schemaVersion: 1, guest: 'gjc-issue240-first-install',
        manifestFingerprint }, request);
      assert.deepEqual(bound, binding);
      assert.deepEqual(resolveLinuxSdkStatePaths({ workingDirectory, homeDirectory, accountHome: homeDirectory,
        environment: { HOME: homeDirectory }, projectEnvironment: { values: {}, dynamic: [] }, xdgDirectories: {} }), rootPaths);
      return bound;
    }
    return Object.freeze({ root, source, request, binding, roles, hostState, bind });
  });
}
