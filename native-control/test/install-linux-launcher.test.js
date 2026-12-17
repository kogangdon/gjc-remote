import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmod, copyFile, link, mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const script = fileURLToPath(new URL('../scripts/install-linux.sh', import.meta.url));
const linux = { skip: process.platform !== 'linux' || process.getuid() === 0 ? 'requires nonroot Linux' : false };
const bash = (args, options = {}) => spawnSync('/bin/bash', ['--noprofile', '--norc', '-p', ...args], {
  cwd: '/', env: { PATH: '/usr/bin:/bin', LANG: 'C', LC_ALL: 'C' }, timeout: 15000, encoding: 'utf8', ...options,
});
const scope = 'a'.repeat(64), environment = 'b'.repeat(64);
const args = (digest) => [digest, String(process.pid), scope, environment];

test('real launcher refuses checkout execution, sourcing, invalid arguments and environment-selected code', linux, () => {
  assert.equal(bash(['-n', script]).status, 0);
  const valid = args('c'.repeat(64));
  assert.equal(bash(['-c', 'source "$1"', 'test', script, ...valid]).status, 64);
  assert.equal(bash(['-c', 'source "$0"', script, ...valid]).status, 64);
  for (const invalid of [[], ['--root'], [...valid, 'extra'], ...['0', '-1', '01', '2147483648', '2/..'].map((pid) =>
    [valid[0], pid, scope, environment]), ...[0, 2, 3].map((index) => valid.map((v, i) => i === index ? 'F'.repeat(64) : v))]) {
    assert.equal(bash([script, ...invalid]).status, 64);
  }
  const result = bash([script, ...valid], { env: { BASH_ENV: '/dev/stdin', PATH: '/tmp' }, input: 'exit 42\n' });
  assert.equal(result.status, 1);
  assert.equal(result.stdout, '');
  assert.match(result.stderr, /protected Linux installation launch required/);
});

function copyDigest(cwd) {
  const result = bash(['-o', 'pipefail', '-c', `/usr/bin/find . -mindepth 1 -print0 | /usr/bin/sort -z |
    /usr/bin/tar --format=gnu --mtime=@0 --owner=0 --group=0 --numeric-owner --no-recursion --null --files-from=- -cf - |
    /usr/bin/sha256sum`], { cwd });
  assert.equal(result.status, 0, result.stderr);
  return result.stdout.split(' ')[0];
}

const networkSource = (profile) => `export const FIRST_INSTALL_NETWORK = '${profile}';\n`;
async function fixture(t, profile = 'systemd-private') {
  const root = await mkdtemp(join(tmpdir(), 'gjc-launch-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const generation = join(root, 'opt/gjc-first-install/generation'), controller = join(generation, 'controller');
  const setup = join(root, 'setup'), attempt = join(setup, 'install-attempt');
  const init = join(root, 'init'), admin = join(root, 'admin'), peerNet = `/proc/${process.pid}/ns/net`;
  const network = join(controller, 'native-control/src/service-linux-first-install-network.js');
  const cgroup = join(root, 'cgroup'), dev = join(root, 'dev'), route = join(root, 'route'), ipv6 = join(root, 'ipv6_route');
  await mkdir(setup, { mode: 0o700 });
  if (profile === 'guest-loopback') await symlink(peerNet, init);
  else await writeFile(init, '');
  await symlink(init, admin);
  await writeFile(cgroup, '0::/system.slice/gjc-first-install-registry.service\n');
  await writeFile(dev, 'Inter-| Receive | Transmit\n face |bytes |bytes\n    lo: 0 0\n');
  await writeFile(route, 'Iface Destination Gateway\n');
  await writeFile(ipv6, '00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000002 00000000 80200001 lo\n');
  for (const dir of ['native-control/src', 'native-control/scripts', 'node_modules/.bin', 'runtime/bin']) {
    await mkdir(join(controller, dir), { recursive: true, mode: 0o755 });
  }
  const launcher = join(controller, 'native-control/scripts/install-linux.sh');
  await writeFile(network, networkSource(profile));
  // Keep the real peer process and namespace identity. Model the guest
  // namespace identities and peer procfs topology without root or unshare.
  const source = (await readFile(script, 'utf8'))
    .replace('generation=/opt/gjc-first-install/g003-first-install-v1', `generation='${generation}'`)
    .replace('setup=/etc/gjc-first-install/g003-first-install-v1', `setup='${setup}'`)
    .replace('/proc/1/ns/net', `'${init}'`)
    .replace('/proc/self/ns/net', `'${admin}'`)
    .replace('"/proc/$peer/cgroup"', `'${cgroup}'`)
    .replace('"/proc/$peer/net/dev"', `'${dev}'`)
    .replace('"/proc/$peer/net/route"', `'${route}'`)
    .replace('"/proc/$peer/net/ipv6_route"', `'${ipv6}'`)
    .replace('$dir != /', `$dir != '${root}'`)
    // This fixture already runs as the modeled peer; it cannot switch UID.
    .replace('as_peer() {', 'as_peer() { os "$@"; return;')
    .replace('owner_gid=0', `owner_gid=${process.getgid()}`)
    .replace('"/proc/$$/status"', `'${join(root, 'installer.status')}'`)
    .replace('$UID != 0 || $EUID != 0', `$UID != ${process.getuid()} || $EUID != ${process.geteuid()}`)
    .replace('peer_uid=999 peer_gid=989', `peer_uid=${process.getuid()} peer_gid=${process.getgid()}`);
  const credentials = join(root, 'installer.status');
  const status = (await readFile('/proc/self/status', 'utf8')).replace(/^Groups:.*$/m, `Groups: ${process.getgid()}`);
  await writeFile(credentials, status);
  await writeFile(launcher, source, { mode: 0o755 });
  const runtime = join(controller, 'runtime/bin/node');
  await copyFile(process.execPath, runtime);
  await chmod(runtime, 0o755);
  const entry = join(controller, 'native-control/src/service-entrypoint.js');
  await writeFile(entry, `#!/usr/bin/env node
const fs = require('node:fs');
const line = fs.readFileSync('/proc/self/stat', 'utf8');
console.log(JSON.stringify({ pid: process.pid, argv: process.argv.slice(2), cwd: process.cwd(), env: process.env,
  startTime: line.slice(line.lastIndexOf(') ') + 2).split(' ')[19], request: fs.readFileSync(0, 'utf8') }));
process.exitCode = 23;
`, { mode: 0o755 });
  await symlink('../../native-control/src/service-entrypoint.js', join(controller, 'node_modules/.bin/gjc-remote-service'));
  for (const name of ['candidate.json', 'commitment.json', 'load-specification.json', '.hidden\nfile']) {
    await writeFile(join(generation, name), '{}', { mode: 0o644 });
  }
  const invoke = (digest = copyDigest(generation)) => bash([launcher, ...args(digest)], {
    env: { NODE_OPTIONS: '--invalid', PATH: '/tmp', TAR_OPTIONS: '--invalid' }, input: '{"request":1}' });
  return { generation, controller, setup, attempt, launcher, runtime, invoke, credentials, status,
    network, init, admin, peerNet, cgroup, dev, route, ipv6 };
}

for (const networkProfile of ['systemd-private', 'guest-loopback']) {
  test(`${networkProfile} preserves PID, request and exit, records the launch exactly once and rejects replay`,
    linux, (t) => reviewedLaunch(t, networkProfile));
  test(`${networkProfile} requires the guest launcher, registry cgroup and selected peer namespace before claim`,
    linux, (t) => rejectNetworkDrift(t, networkProfile));
}

async function reviewedLaunch(t, networkProfile) {
  const { generation, controller, attempt, invoke, dev } = await fixture(t, networkProfile);
  if (networkProfile === 'guest-loopback') await writeFile(dev, ' eth0: 10 0\n', { flag: 'a' });
  const digest = copyDigest(generation);
  await chmod(generation, 0o700);
  assert.equal(invoke(digest).status, 1, 'an inaccessible installed wrapper cannot host the peer');
  await chmod(generation, 0o755);
  const result = invoke(digest);
  assert.equal(result.status, 23, result.stderr);
  const { startTime, ...observed } = JSON.parse(result.stdout);
  assert.deepEqual(observed, { pid: result.pid, argv: ['install'], cwd: '/', request: '{"request":1}',
    env: { PATH: `${controller}/runtime/bin:${controller}/node_modules/.bin`, HOME: '/nonexistent', LANG: 'C', LC_ALL: 'C', TZ: 'UTC' } });
  const record = join(attempt, 'launch.json');
  assert.equal((await stat(attempt)).mode & 0o7777, 0o700);
  assert.equal((await stat(record)).mode & 0o7777, 0o400);
  const bootId = `linux:${(await readFile('/proc/sys/kernel/random/boot_id', 'utf8')).trim()}`;
  const peer = await readFile('/proc/self/stat', 'utf8');
  const net = await stat('/proc/self/ns/net', { bigint: true });
  const expected = { schemaVersion: 1, profile: 'direct-reviewed-copy-v1', networkProfile, copySha256: digest,
    candidateSha256: createHash('sha256').update('{}').digest('hex'), scopeFingerprint: scope, environmentSha256: environment,
    installer: { pid: result.pid, startTime, bootId }, peerProcess: { pid: process.pid,
      startTime: peer.slice(peer.lastIndexOf(') ') + 2).split(' ')[19], bootId,
      netns: { device: String(net.dev), inode: String(net.ino) } } };
  assert.equal(await readFile(record, 'utf8'), `${JSON.stringify(expected)}\n`);
  assert.equal(invoke(digest).status, 1);
  assert.equal(await readFile(record, 'utf8'), `${JSON.stringify(expected)}\n`);
}

async function rejectNetworkDrift(t, networkProfile) {
  const { generation, attempt, invoke, init, admin, cgroup, peerNet, network } = await fixture(t, networkProfile);
  const digest = copyDigest(generation);
  await writeFile(network, networkSource(networkProfile) + 'export const extra = true;\n');
  assert.equal(invoke().status, 1);
  await assert.rejects(stat(attempt), { code: 'ENOENT' });
  await writeFile(network, networkSource(networkProfile));
  const refused = async () => {
    assert.equal(invoke(digest).status, 1);
    await assert.rejects(stat(attempt), { code: 'ENOENT' });
  };
  const expected = await readFile(cgroup);
  await writeFile(cgroup, '0::/system.slice/other.service\n');
  await refused();
  await writeFile(cgroup, expected);
  await rm(admin);
  await writeFile(admin, '');
  await refused();
  await rm(admin);
  await symlink(init, admin);
  await rm(init);
  if (networkProfile === 'guest-loopback') await writeFile(init, '');
  else await symlink(peerNet, init);
  await refused();
}

test('private topology and exact network module bytes are required even for a matching copy digest', linux, async (t) => {
  const { attempt, invoke, network, dev, route, ipv6 } = await fixture(t);
  const source = networkSource('systemd-private');
  for (const [path, bytes] of [
    [network, source.trimEnd()], [network, source + '\n'], [network, source + '\0'],
    [network, source.replace('\n', '\r\n')], [network, networkSource('other')],
    [dev, 'Inter-| Receive | Transmit\n face |bytes |bytes\n'],
    [dev, `${await readFile(dev, 'utf8')} eth0: 0 0\n`],
    [route, `${await readFile(route, 'utf8')}eth0 00000000 01000000\n`],
    [ipv6, (await readFile(ipv6, 'utf8')).replace(' lo', ' eth0')],
  ]) {
    const original = await readFile(path);
    await writeFile(path, bytes);
    assert.equal(invoke().status, 1, path);
    await assert.rejects(stat(attempt), { code: 'ENOENT' });
    await writeFile(path, original);
  }
  await rm(network);
  await writeFile(`${network}.alias`, source);
  await symlink(`${network}.alias`, network);
  assert.equal(invoke().status, 1);
  await assert.rejects(stat(attempt), { code: 'ENOENT' });
});

test('copy digest and protection failures precede claim; an incomplete claim cannot be reused', linux, async (t) => {
  const { generation, setup, attempt, launcher, invoke, credentials, status } = await fixture(t);
  const digest = copyDigest(generation);
  for (const bad of [status.replace(/^Groups:.*$/m, `Groups: ${process.getgid()} 0`),
    status.replace(/^Gid:.*$/m, `Gid: ${process.getgid()} ${process.getgid()} 0 0`)]) {
    await writeFile(credentials, bad);
    assert.equal(invoke(digest).status, 1);
    await assert.rejects(stat(attempt), { code: 'ENOENT' });
  }
  await writeFile(credentials, status);
  const hidden = join(generation, '.hidden\nfile');
  await writeFile(hidden, 'changed');
  assert.equal(invoke(digest).status, 1);
  await writeFile(hidden, '{}');
  await chmod(hidden, 0o444);
  assert.equal(invoke(digest).status, 1);
  await chmod(hidden, 0o666);
  assert.equal(invoke().status, 1);
  await chmod(hidden, 0o644);
  const alias = join(generation, 'alias');
  await link(hidden, alias);
  assert.equal(invoke().status, 1);
  await rm(alias);
  await chmod(setup, 0o777);
  assert.equal(invoke().status, 1);
  await chmod(setup, 0o700);
  const source = await readFile(launcher, 'utf8');
  await writeFile(launcher, source.replace(`peer_gid=${process.getgid()}`, `peer_gid=${process.getgid() + 1}`));
  assert.equal(invoke().status, 1);
  await writeFile(launcher, source);
  await mkdir(attempt);
  assert.equal(invoke().status, 1);
  await assert.rejects(stat(join(attempt, 'launch.json')), { code: 'ENOENT' });
});

test('no PATH fallback or retry after exec failure', linux, async (t) => {
  const { controller, runtime, attempt, invoke } = await fixture(t);
  await rm(runtime);
  await writeFile(runtime, '#!/missing-interpreter\n', { mode: 0o755 });
  for (const path of ['node_modules/.bin/node', 'runtime/bin/gjc-remote-service']) {
    const shadow = join(controller, path);
    await symlink('/missing', shadow);
    assert.equal(invoke().status, 1);
    await rm(shadow);
  }
  assert.equal(invoke().status, 127);
  assert.equal((await stat(join(attempt, 'launch.json'))).mode & 0o7777, 0o400);
  assert.equal(invoke().status, 1);
});
