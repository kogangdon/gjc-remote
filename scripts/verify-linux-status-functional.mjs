// Development functional evidence only. The ordinary installed bin, native
// worker, command host, systemctl, store and receipt validation are all real.
// Builds and fixture signing happen only in a fresh private temp installation.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const self = fileURLToPath(import.meta.url), root = dirname(dirname(self));
const command = 'gjc-remote-service';
const prefix = '/tmp/gjc-status-functional-';
const sandbox = ['/usr/bin/setpriv', '--no-new-privs', '--landlock-access',
  'fs:write-file,remove-dir,remove-file,make-char,make-dir,make-reg,make-sock,make-fifo,make-block,make-sym,refer,truncate',
  '--landlock-rule', 'path-beneath:write-file:/dev/null'];
const hash = (x) => createHash('sha256').update(x).digest('hex');
const run = (file, args, options = {}) => {
  const r = spawnSync(file, args, { cwd: root, maxBuffer: 32 << 20, timeout: 120000, ...options });
  if (r.error || r.signal || r.status !== 0) throw Error(`${basename(file)} failed: ${r.error?.code ?? r.signal ?? r.status}: ${String(r.stderr).slice(-2000)} ${String(r.stdout).slice(-1500)}`);
  return r.stdout;
};
function safeStage(dir) {
  assert.match(dir, /^\/tmp\/gjc-status-functional-[a-zA-Z0-9]{6,16}$/);
  return dir;
}
function permissionProbe() {
  assert.equal(process.platform, 'linux');
  assert.equal(process.getuid(), 1000); assert.equal(process.getgid(), 1000);
  assert.equal(process.geteuid(), 1000); assert.equal(process.getegid(), 1000);
  assert.ok(process.getgroups().every((g) => g === 1000));
}
function fixtureAdapter(binding, seedDigest, nodeDigest) {
  // Literal installation data, never a PATH, environment, caller or request
  // switch. The negative write-open is specific to our mode-0600 sentinel.
  return String.raw`// Disposable fixture only; this module is never installed for production.
import { readFileSync, realpathSync, openSync, closeSync, constants } from 'node:fs';
import { createHash } from 'node:crypto';
const binding = ${JSON.stringify(binding)};
const digest = (path) => createHash('sha256').update(readFileSync(path)).digest('hex');
export const linuxStatusInstallation = Object.freeze({
  acquire() {
    if (process.platform !== 'linux' || process.arch !== ${JSON.stringify(process.arch)} ||
        process.getuid() !== 1000 || process.geteuid() !== 1000 || process.getgid() !== 1000 ||
        process.getegid() !== 1000 || process.getgroups().some((gid) => gid !== 1000) || process.execArgv.length) return null;
    if (realpathSync(process.execPath) !== ${JSON.stringify(realpathSync(process.execPath))} ||
        realpathSync(process.argv[1]) !== ${JSON.stringify(join(root, 'native-control/src/service-entrypoint.js'))}) return null;
    const status = readFileSync('/proc/self/status', 'utf8');
    if (!/^NoNewPrivs:\s*1$/m.test(status) || !['CapEff', 'CapPrm', 'CapInh', 'CapAmb'].every(
      (key) => new RegExp('^' + key + ':\\s*0+$', 'm').test(status))) return null;
    try {
      const fd = openSync(${JSON.stringify(join(root, '.gjc-status-functional-staging.json'))}, constants.O_WRONLY | constants.O_NOFOLLOW);
      closeSync(fd);
      return null;
    } catch (error) {
      if (error.code !== 'EACCES' && error.code !== 'EROFS') return null;
    }
    const path = ${JSON.stringify(join(root, 'native-control/build/Release/service-status-bridge.node'))};
    if (digest(process.execPath) !== ${JSON.stringify(nodeDigest)} || digest(path) !== ${JSON.stringify(seedDigest)}) return null;
    const module = { exports: {} };
    process.dlopen(module, path);
    return { binding, seed: module.exports };
  },
});
`;
}
function stage(commit, toolchainNode, sourceArchiveSha256) {
  permissionProbe(); safeStage(root);
  assert.match(commit, /^[a-f0-9]{40}$/);
  assert.match(sourceArchiveSha256, /^[a-f0-9]{64}$/);
  assert.ok(Number(process.versions.node.split('.')[0]) >= 26);
  const st = lstatSync(root, { bigint: true }); assert.equal(realpathSync(root), root);
  assert.equal(st.uid, 1000n); assert.equal(st.mode & 0o777n, 0o700n); assert.equal(existsSync(join(root, '.git')), false);
  process.umask(0o077);
  const node = realpathSync(process.execPath), nodeBin = dirname(node);
  const userPath = `${nodeBin}:${root}/node_modules/.bin:/usr/bin:/bin`;
  const sandboxEnv = { PATH: userPath, HOME: '/nonexistent', LANG: 'C', LC_ALL: 'C', TZ: 'UTC' };
  const roles = Object.fromEntries(Object.entries({ bot: 1, daemon: 2, management: 1000, recovery: 3, system: 0 })
    .map(([name, id]) => [name, { kind: 'uid', value: `uid:${id}` }]));
  for (const { value } of Object.values(roles)) run('/usr/bin/getent', ['passwd', value.slice(4)]);
  writeFileSync(join(root, '.gjc-status-functional-staging.json'), JSON.stringify({ schemaVersion: 1, kind: 'gjc-status-functional-disposable',
    rootDevice: String(st.dev), rootInode: String(st.ino), stagingPid: process.pid, managementUid: 1000, managementGid: 1000, sourceCommit: commit }), { flag: 'wx', mode: 0o600 });
  writeFileSync(join(root, 'package.json'), JSON.stringify({ private: true, workspaces: ['native-control', 'shared'] }), { flag: 'wx' });
  const toolchainRoot = dirname(dirname(realpathSync(toolchainNode)));
  const npm = join(toolchainRoot, 'lib/node_modules/npm/bin/npm-cli.js');
  run(node, [npm, 'install', '--offline', '--ignore-scripts', '--no-audit', '--no-fund', '--omit=dev'], { env: { HOME: process.env.HOME, PATH: `${nodeBin}:/usr/bin:/bin` } });
  const release = join(root, 'native-control/build/Release'); mkdirSync(release, { recursive: true });
  const compile = (args) => run('/usr/bin/c++', ['-std=c++17', '-O2', '-DNAPI_VERSION=8', '-fstack-protector-strong', '-Wl,-z,relro,-z,now', ...args], { timeout: 240000 });
  const addon = ['-fPIC', '-shared', '-I', join(toolchainRoot, 'include/node')];
  compile([...addon, '-DNODE_GYP_MODULE_NAME=native_control', 'native-control/src/addon.cc', '-lacl', '-o', join(release, 'native_control.node')]);
  compile([...addon, 'native-control/src/service-status-bridge.cc', '-o', join(release, 'service-status-bridge.node')]);
  compile(['native-control/src/service-status-host.cc', '-o', join(release, 'service-status-host')]);
  return exercise({ commit, sourceArchiveSha256, release, node, roles, sandboxEnv });
}
async function exercise({ commit, sourceArchiveSha256, release, node, roles, sandboxEnv }) {
  const { canonicalJsonBytes } = await import('@gjc-remote/shared/strict-json');
  const { serviceKeyForTarget, validateServiceStatusReceipt } = await import('@gjc-remote/shared/service-lifecycle-envelope');
  const { canonicalServiceReceipt } = await import('../native-control/src/service-cli.js');
  const { prepareDevelopmentStatusArtifacts } = await import('../native-control/test-fixtures/service-status-development-artifacts.mjs');
  const bin = join(root, 'node_modules/.bin', command);
  assert.equal(realpathSync(bin), join(root, 'native-control/src/service-entrypoint.js'));
  const productFiles = ['native-control/src/service-entrypoint.js', 'native-control/src/service-entrypoint-runtime.js',
    'native-control/src/service-linux-status-execution.js', 'native-control/src/service-linux-status-result.js',
    'native-control/build/Release/native_control.node', 'native-control/build/Release/service-status-bridge.node',
    'native-control/build/Release/service-status-host'];
  const productDigests = () => Object.fromEntries(productFiles.map((name) => [name, hash(readFileSync(join(root, name)))]));
  const productSha256 = productDigests();
  const call = (target, confined = true) => {
    // The negative control keeps no_new_privs. Only the filesystem restriction
    // is removed, so denial cannot be due merely to different privilege flags.
    const [exe, ...args] = [...(confined ? sandbox : sandbox.slice(0, 2)), command, 'status'];
    const r = spawnSync(exe, args, { cwd: '/', env: sandboxEnv, input: canonicalJsonBytes({ schemaVersion: 1, roles, target }), encoding: 'utf8', timeout: 30000, maxBuffer: 65536 });
    assert.ifError(r.error); assert.equal(r.signal, null); assert.equal(r.stderr, '');
    const receipt = JSON.parse(r.stdout); assert.equal(r.stdout, canonicalServiceReceipt(receipt).toString() + '\n');
    return { exit: r.status, receipt };
  };
  const probe = (unit) => run('/usr/bin/systemctl', ['show', unit, '--property=Id,LoadState,ActiveState,SubState,MainPID'], { env: sandboxEnv }).toString();
  const baseline = call({ component: 'bot' }); assert.equal(baseline.exit, 1); assert.equal(baseline.receipt.code, 'SERVICE_UNSUPPORTED');
  const binding = await prepareDevelopmentStatusArtifacts({ root, managementUid: 1000, managementGid: 1000, roles });
  const installer = join(root, 'native-control/src/service-linux-status-installation.js');
  assert.ok(lstatSync(installer).isFile());
  writeFileSync(installer, fixtureAdapter(binding, hash(readFileSync(join(release, 'service-status-bridge.node'))), hash(readFileSync(node))));
  const unconfined = call({ component: 'bot' }, false); assert.equal(unconfined.exit, 1); assert.equal(unconfined.receipt.code, 'SERVICE_UNSUPPORTED');
  const rows = [];
  for (const target of [{ component: 'bot' }, { component: 'daemon', hostId: 'gjc-status-functional-test' }]) {
    const key = serviceKeyForTarget(target), unit = target.component === 'bot' ? 'gjc-remote-bot.service' : `gjc-remote-daemon@${key}.service`;
    const before = probe(unit); assert.equal(before.split('\n').includes(`Id=${unit}`), true); assert.match(before, /^LoadState=not-found$/m);
    let result, after, end;
    const start = Date.now(); // Both the harness and the subject run in this same guest.
    try { result = call(target); end = Date.now(); } finally { after = probe(unit); }
    assert.equal(after, before); assert.equal(result.exit, 0, JSON.stringify(result));
    const e = result.receipt; assert.equal(e.status, 'ok'); assert.equal(e.operation, 'status'); assert.equal(e.writes, 0); validateServiceStatusReceipt(e.receipt);
    assert.equal(e.receipt.serviceKey, key); assert.equal(e.receipt.component, target.component); assert.equal(e.receipt.service, 'missing');
    assert.equal(e.receipt.ownership, 'absent'); assert.equal(e.receipt.platform, 'linux'); assert.equal(e.receipt.architecture, process.arch);
    assert.ok(e.receipt.observedAtMs >= start && e.receipt.observedAtMs <= end, 'receipt is outside the actual invocation');
    assert.match(before, /^ActiveState=inactive$/m); assert.match(before, /^SubState=dead$/m); assert.match(before, /^MainPID=0$/m);
    rows.push({ target, unit, startMs: start, endMs: end, before: before.trim().split('\n'), after: after.trim().split('\n'), ...result });
  }
  assert.deepEqual(productDigests(), productSha256);
  console.log(JSON.stringify({ scope: 'disposable-development-only', sourceHead: commit, source: 'working-tree', sourceArchiveSha256, productSha256,
    installedBin: bin, node, uid: process.getuid(), gid: process.getgid(),
    generation: binding.generation, sandbox: 'Landlock file-write denial; no_new_privs; zero ambient/effective/permitted/inheritable capabilities',
    defaultPackageControl: baseline, unconfinedControl: unconfined, rows }));
}

function launch() {
  const windows = process.platform === 'win32';
  if (!windows) permissionProbe();
  assert.ok(windows || process.platform === 'linux');
  const node = windows ? process.argv[2] : process.execPath;
  assert.ok(typeof node === 'string' && node.startsWith('/') && !node.includes(':') && basename(node) === 'node', 'supply the absolute Linux Node 26+ executable as the only Windows argument');
  const wsl = ['-d', 'gjc-issue240-ubuntu', '-u', 'gjc-status-test', '--cd', '/', '--exec'];
  const guest = (file, args, opts) => windows ? run('wsl.exe', [...wsl, file, ...args], opts) : run(file, args, opts);
  const commit = run('git', ['rev-parse', 'HEAD']).toString().trim();
  const files = run('git', ['ls-files', '-co', '--exclude-standard', '-z', '--', 'native-control/src', 'shared', 'native-control/package.json',
    'native-control/release-keys/trusted.json', 'native-control/scripts/verify-build.mjs', 'native-control/test-fixtures/service-status-development-artifacts.mjs', 'scripts/verify-linux-status-functional.mjs']).toString().split('\0')
    .filter((x) => /^(?:shared\/[^/]+\.(?:js|json)|native-control\/src\/[A-Za-z0-9_.-]+|native-control\/package\.json|native-control\/release-keys\/trusted\.json|native-control\/scripts\/verify-build\.mjs|native-control\/test-fixtures\/service-status-development-artifacts\.mjs|scripts\/verify-linux-status-functional\.mjs)$/.test(x));
  for (const file of files) assert.ok(lstatSync(join(root, file)).isFile());
  const dir = safeStage(guest('/usr/bin/mktemp', ['-d', `${prefix}XXXXXXXX`]).toString().trim());
  try {
    const data = run('tar', ['-cf', '-', ...files]); guest('/usr/bin/tar', ['--no-same-owner', '-xf', '-', '-C', dir], { input: data });
    // The upstream debug-bearing Node ELF can exceed the inventory's 128 MiB
    // single-object bound. Stage a conventional stripped runtime, then use and
    // measure that exact executable everywhere. Never edit the source runtime.
    guest('/usr/bin/mkdir', ['-p', `${dir}/runtime/bin`]);
    guest('/usr/bin/strip', ['--strip-unneeded', '-o', `${dir}/runtime/bin/node`, node]);
    guest('/usr/bin/chmod', ['0555', `${dir}/runtime/bin/node`]);
    const r = guest(`${dir}/runtime/bin/node`, [`${dir}/scripts/verify-linux-status-functional.mjs`, '--stage', commit, node, hash(data)], { timeout: 420000 });
    process.stdout.write(r);
  } finally { guest('/usr/bin/rm', ['-rf', '--', dir]); }
}
if (process.argv[1] && resolve(process.argv[1]) === self) {
  if (process.argv[2] === '--stage') await stage(process.argv[3], process.argv[4], process.argv[5]); else launch();
}
