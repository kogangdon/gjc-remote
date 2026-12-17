// Only the independently provisioned dwait observation package installs this
// as src/service-linux-status-installation.js. No credentials or install slot.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { closeSync, constants, fstatSync, openSync, readFileSync, realpathSync } from 'node:fs';
import { parseCanonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { linuxFirstInstallConditionsArgv } from '../src/service-linux.js';

const root = '/opt/gjc-running-dwait-v1';
const stopped = false;
const controller = `${root}/controller`;
const node = `${controller}/runtime/bin/node`;
const bridge = `${controller}/native-control/build/Release/service-status-bridge.node`;
const generation = '5e2f7dcad31d6b250b175c25f6a258e1488886dfa648ce9dc83419587492559b';
const boot = '901eac44-aa1d-49d4-920a-e9e3631ffd70';
const serviceKey = 'gjc-first-install-daemon-16ea138cc41a90c78d3a0fbea270c0df7b512cbdfcb441879ec7cca455022134';
const unit = `gjc-remote-daemon@${serviceKey}.service`;
const invocation = '9d655aa08cfd45f393e5ae3b7a0bbb33';
const manifest = 'b49873bf222a081de5719a79db1faadf5450ac1edc8914efa613e055b0df645c';
const resource = '981a833d17392013504848061b667a53e6a7c099859088edfe7cf398617ac0a4';
const ids = { system: 0, recovery: 995, daemon: 997, bot: 999, management: 1000 };
const env = { PATH: `${controller}/runtime/bin:${controller}/node_modules/.bin`, HOME: '/nonexistent',
  LANG: 'C', LC_ALL: 'C', TZ: 'UTC' };

function requireProof(ok) {
  if (!ok) throw new Error('unverified dwait observation');
}
function digest(bytes) { return createHash('sha256').update(bytes).digest('hex'); }
function retire(fd) {
  try { closeSync(fd); }
  catch { throw Object.assign(new Error('status close unconfirmed'), { cleanupUncertain: true }); }
}
function protectedFile(path, maximum, use) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const st = fstatSync(fd);
    requireProof(st.isFile() && st.uid === 0 && st.gid === 0 && st.nlink === 1 &&
      !(st.mode & 0o7022) && st.size > 0 && st.size <= maximum);
    const bytes = readFileSync(fd);
    requireProof(bytes.length === st.size);
    return use(bytes, fd);
  } finally { retire(fd); }
}
function verifyBinding(binding) {
  requireProof(binding.generation === generation && binding.managementGid === 1000 &&
    Object.entries(ids).every(([role, uid]) => binding.roles[role].kind === 'uid' && binding.roles[role].value === `uid:${uid}`) &&
    binding.canonicalPolicy.sha256 === '83975aea0f4268ac33d055987ec231d515772cb1438f2452f777795b2c892705' &&
    binding.privatePolicy.sha256 === '9961e3213f8fbdacbd26c9f415d22fbb316ad50eacac27a54eb6cbaa2c29cfc7');
}

export const linuxStatusInstallation = Object.freeze({
  acquire() {
    if (process.platform !== 'linux' || process.arch !== 'x64' || process.getuid() !== 1000 ||
        process.geteuid() !== 1000 || process.getgid() !== 1000 || process.getegid() !== 1000 ||
        process.getgroups().some(gid => gid !== 1000) || process.execArgv.length || process.cwd() !== '/' ||
        import.meta.url !== `file://${controller}/native-control/src/service-linux-status-installation.js` ||
        process.execPath !== node || realpathSync(process.argv[1]) !== `${controller}/native-control/src/service-entrypoint.js` ||
        Object.keys(process.env).length !== Object.keys(env).length ||
        Object.entries(env).some(([key, value]) => process.env[key] !== value)) return null;
    const status = readFileSync('/proc/self/status', 'utf8');
    if (!/^NoNewPrivs:\s*1$/m.test(status) || !['Inh', 'Prm', 'Eff', 'Amb'].every(name =>
      new RegExp(`^Cap${name}:\\s*0+$`, 'm').test(status)) ||
        readFileSync('/etc/machine-id', 'ascii').trim() !== '17f3f268abce4e0e9768011b4af3cf90' ||
        readFileSync('/proc/sys/kernel/random/boot_id', 'ascii').trim() !== boot) return null;
    // The issuer checks this otherwise writable proc file on both sides of
    // Landlock. This negative check alone is not a substitute for that handoff.
    let fd;
    try { fd = openSync('/proc/self/comm', constants.O_WRONLY | constants.O_NOFOLLOW); }
    catch (error) { if (error.code !== 'EACCES') return null; }
    if (fd !== undefined) { retire(fd); return null; }
    const binding = protectedFile(`${root}/binding.json`, 4096, bytes =>
      parseCanonicalJsonBytes(bytes, { maxBytes: 4096, maxNodes: 64, maxDepth: 5 }));
    verifyBinding(binding);
    requireProof(protectedFile(node, 256 << 20, digest) === 'e9808148eec2028d0274b28cd495aa871c8d0b4982a1f600187664e903f98d0f');
    const seed = protectedFile(bridge, 16 << 20, (bytes, image) => {
      requireProof(digest(bytes) === '736b6daff50959d26acc2f846d5436d05287d4fe914aa36fabcc4f7d72d3e4f8');
      const loaded = { exports: {} };
      process.dlopen(loaded, `/proc/self/fd/${image}`);
      return loaded.exports;
    });
    return { binding, seed };
  },
});

// W supplies both raw full systemctl projections. Only this already committed
// resource can use B's typed proof; the display placeholder proves nothing.
export function matchesRunningProjection(tx, bootId, manager) {
  return bootId === `linux:${boot}` && tx.schemaVersion === 2 && tx.evidenceProfile === 'linux-package-v2' &&
    tx.serviceKey === serviceKey && tx.phase === 'committed' && tx.substep === 'observed' &&
    tx.transactionFingerprint === 'fd660550c82fff3bf9b70bb572fcaaf21c6a2f8b74c5efadf5725ee792aecc5e' &&
    tx.final.manifestFingerprint === manifest && tx.final.resourceProof === resource &&
    manager.InvocationID === invocation && manager.User === 'gjc-daemon' &&
    (stopped
      ? manager.ActiveState === 'inactive' && manager.SubState === 'dead' && manager.MainPID === '0' &&
        manager.ControlGroup === '' && manager.UID === '[not set]'
      : manager.ActiveState === 'active' && manager.SubState === 'running' && manager.MainPID === '27131' &&
        manager.UID === '997') &&
    manager.UnitFileState === 'enabled' && manager.LoadState === 'loaded' &&
    manager.ConditionResult === 'yes' && manager.AssertResult === 'yes' &&
    manager.Conditions === '[unprintable]' && manager.Asserts === '[unprintable]';
}

// Exact systemd 255 --json=short encoding also rejects duplicate keys, extra
// rows and invalid UTF-8. Timestamps are for this invocation, not defaults.
const typed = Buffer.from([
  ['s', unit], ['a(sbbsi)', []], ['a(sbbsi)', []], ['t', 148818217711], ['t', 148818217712],
  ['b', true], ['b', true], ['ay', [...Buffer.from(invocation, 'hex')]],
  ['s', stopped ? 'inactive' : 'active'], ['s', stopped ? 'dead' : 'running'],
].map(([type, data]) => JSON.stringify({ type, data }) + '\n').join(''));
function observe(budget) {
  const [image, ...argv] = linuxFirstInstallConditionsArgv(unit);
  requireProof(image === '/usr/bin/busctl' && protectedFile(image, 1 << 20, digest) ===
    '55de316380235403dee2a22a24d1cd6106b461d967b857c9d25ffb80f41f2dc2');
  const state = budget.checkpoint();
  requireProof(state.admitted && state.remainingNs >= 1000000n);
  const result = spawnSync(image, argv, { cwd: '/', shell: false, env: { LANG: 'C', LC_ALL: 'C' },
    stdio: ['ignore', 'pipe', 'pipe'], timeout: Math.min(5000, Number(state.remainingNs / 1000000n)),
    killSignal: 'SIGKILL', maxBuffer: 4096 });
  requireProof(budget.checkpoint().admitted && !result.error && result.signal === null && result.status === 0 &&
    result.stderr.length === 0 && typed.equals(result.stdout));
}

// Only B owns the observer. Same shared decision, timer, actor claim and
// deadline throughout. H is unchanged and still executes exactly two shows.
export function bracketRunningStatus(budget, target, binding) {
  verifyBinding(binding);
  requireProof(target.serviceKey === serviceKey && target.component === 'daemon' &&
    target.platform === 'linux' && target.architecture === 'x64');
  observe(budget);
  return Object.freeze({ ...budget, seal(envelope) {
    if (envelope?.status === 'refused') return budget.seal();
    try {
      const r = envelope.receipt;
      requireProof(envelope.status === 'ok' && envelope.writes === 0 && r.serviceKey === serviceKey &&
        r.manifestFingerprint === manifest && r.resourceProof === resource && r.serviceGeneration === 1 &&
        r.ownership === 'owned' && r.service === (stopped ? 'stopped' : 'running') &&
        r.activation === 'enabled' && r.recovery === 'clean');
      observe(budget);
    } catch { budget.stop('PROTOCOL'); return; }
    return budget.seal();
  } });
}
