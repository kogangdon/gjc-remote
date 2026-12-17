// Installed only in a measured V3 observation copy. The builder prepends the
// reviewed `pins` literal. stdin, environment and the store cannot select it.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { closeSync, constants, fstatSync, openSync, readFileSync, realpathSync } from 'node:fs';
import { parseCanonicalJsonBytes } from '../../shared/strict-json.js';
import { linuxFirstInstallConditionsArgv } from './service-linux.js';

const { root, generation, machine, boot, serviceKey, invocation, pid, stopped, manifest, resource } = pins;
const controller = `${root}/controller`;
const node = `${controller}/runtime/bin/node`;
const unit = `gjc-remote-daemon@${serviceKey}.service`;
const env = { PATH: `${controller}/runtime/bin:${controller}/node_modules/.bin`, HOME: '/nonexistent',
  LANG: 'C', LC_ALL: 'C', TZ: 'UTC' };

function check(ok) {
  if (!ok) throw new Error('V3 observation refused');
}
function retire(fd) {
  try { closeSync(fd); }
  catch { throw Object.assign(new Error('unconfirmed observation close'), { cleanupUncertain: true }); }
}
function verified(path, maximum, digest, use) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const st = fstatSync(fd);
    check(st.isFile() && st.uid === 0 && st.gid === 0 && st.nlink === 1 && !(st.mode & 0o7022) &&
      st.size > 0 && st.size <= maximum);
    const bytes = readFileSync(fd);
    check(bytes.length === st.size && createHash('sha256').update(bytes).digest('hex') === digest);
    return use(fd);
  } finally { retire(fd); }
}
function bindingRecord() {
  const fd = openSync(`${root}/binding.json`, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const st = fstatSync(fd);
    check(st.isFile() && st.uid === 0 && st.gid === 0 && st.nlink === 1 && (st.mode & 0o7777) === 0o444 && st.size <= 4096);
    const binding = parseCanonicalJsonBytes(readFileSync(fd), { maxBytes: 4096, maxDepth: 5, maxNodes: 64 });
    check(binding.generation === generation && binding.managementGid === 1000 &&
      binding.canonicalPolicy.sha256 === pins.canonicalPolicy && binding.privatePolicy.sha256 === pins.privatePolicy);
    for (const [role, uid] of Object.entries({ system: 0, bot: 999, daemon: 997, recovery: 995, management: 1000 })) {
      check(binding.roles[role].kind === 'uid' && binding.roles[role].value === `uid:${uid}`);
    }
    return binding;
  } finally { retire(fd); }
}
export const linuxStatusInstallation = Object.freeze({
  acquire() {
    if (process.platform !== 'linux' || process.arch !== 'x64' || process.getuid() !== 1000 ||
        process.geteuid() !== 1000 || process.getgid() !== 1000 || process.getegid() !== 1000 ||
        process.getgroups().some(id => id !== 1000) || process.execArgv.length || process.cwd() !== '/' ||
        import.meta.url !== `file://${controller}/native-control/src/service-linux-status-installation.js` ||
        process.execPath !== node || realpathSync(process.argv[1]) !== `${controller}/native-control/src/service-entrypoint.js` ||
        Object.keys(process.env).length !== Object.keys(env).length ||
        Object.entries(env).some(([key, value]) => process.env[key] !== value)) return null;
    const status = readFileSync('/proc/self/status', 'ascii');
    if (!/^NoNewPrivs:\s*1$/m.test(status) || !['Inh', 'Prm', 'Eff', 'Amb'].every(name =>
      new RegExp(`^Cap${name}:\\s*0+$`, 'm').test(status)) ||
        readFileSync('/etc/machine-id', 'ascii').trim() !== machine ||
        readFileSync('/proc/sys/kernel/random/boot_id', 'ascii').trim() !== boot) return null;
    let fd;
    try { fd = openSync('/proc/self/comm', constants.O_WRONLY | constants.O_NOFOLLOW); }
    catch (error) { if (error.code !== 'EACCES') return null; }
    if (fd !== undefined) { retire(fd); return null; }
    const binding = bindingRecord();
    verified(node, 256 << 20, pins.node, () => true);
    const seed = verified(`${controller}/native-control/build/Release/service-status-bridge.node`, 16 << 20,
      pins.bridge, image => {
        const loaded = { exports: {} };
        process.dlopen(loaded, `/proc/self/fd/${image}`);
        return loaded.exports;
      });
    return { binding, seed };
  },
});

// W must obtain two matching raw manager reads through H. A display value of
// [unprintable] is usable only inside B's independent typed bracket below.
export function matchesRunningProjection(tx, bootId, manager) {
  return bootId === `linux:${boot}` && tx.schemaVersion === 3 && tx.evidenceProfile === 'linux-package-v3' &&
    tx.operation === 'install' && tx.serviceGeneration === 1 && tx.serviceKey === serviceKey &&
    tx.phase === 'committed' && tx.substep === 'observed' && tx.transactionFingerprint === pins.head &&
    tx.final.manifestFingerprint === manifest && tx.final.resourceProof === resource &&
    tx.transition.expectedAfterResourceFingerprint === pins.platformResource &&
    tx.candidate.applicationManifestFingerprint === pins.application &&
    manager.InvocationID === invocation && manager.User === 'gjc-daemon' &&
    manager.ActiveState === (stopped ? 'inactive' : 'active') && manager.SubState === (stopped ? 'dead' : 'running') &&
    manager.MainPID === (stopped ? '0' : String(pid)) && manager.UID === (stopped ? '[not set]' : '997') &&
    manager.ControlGroup === (stopped ? '' : `/system.slice/${unit}`) &&
    manager.UnitFileState === 'enabled' && manager.LoadState === 'loaded' &&
    manager.ConditionResult === 'yes' && manager.AssertResult === 'yes' &&
    manager.Conditions === '[unprintable]' && manager.Asserts === '[unprintable]';
}

const expected = Buffer.from([
  ['s', unit], ['a(sbbsi)', []], ['a(sbbsi)', []], ['t', pins.conditionTime], ['t', pins.assertTime],
  ['b', true], ['b', true], ['ay', [...Buffer.from(invocation, 'hex')]],
  ['s', stopped ? 'inactive' : 'active'], ['s', stopped ? 'dead' : 'running'],
].map(([type, data]) => JSON.stringify({ type, data }) + '\n').join(''));
function observe(budget) {
  const [path, ...args] = linuxFirstInstallConditionsArgv(unit);
  check(path === '/usr/bin/busctl');
  verified(path, 1 << 20, pins.busctl, fd => {
    const state = budget.checkpoint();
    check(state.admitted && state.remainingNs >= 1000000n);
    const result = spawnSync('/proc/self/fd/3', args, { argv0: path, cwd: '/', shell: false,
      env: { LANG: 'C', LC_ALL: 'C' }, stdio: ['ignore', 'pipe', 'pipe', fd],
      timeout: Math.min(5000, Number(state.remainingNs / 1000000n)), killSignal: 'SIGKILL', maxBuffer: 4096 });
    check(!result.error && result.signal === null && result.status === 0 &&
      result.stderr.length === 0 && expected.equals(result.stdout));
  });
  check(budget.checkpoint().admitted);
}
export function bracketRunningStatus(budget, target, binding) {
  check(binding.generation === generation && target.serviceKey === serviceKey && target.component === 'daemon' &&
    target.platform === 'linux' && target.architecture === 'x64');
  observe(budget);
  return Object.freeze({ ...budget, seal(envelope) {
    if (envelope?.status === 'refused') return budget.seal();
    try {
      const r = envelope.receipt;
      check(envelope.status === 'ok' && envelope.writes === 0 && r.serviceKey === serviceKey &&
        r.manifestFingerprint === manifest && r.resourceProof === resource && r.serviceGeneration === 1 &&
        r.ownership === 'owned' && r.service === (stopped ? 'stopped' : 'running') &&
        r.activation === 'enabled' && r.recovery === 'clean');
      observe(budget);
    } catch { budget.stop('PROTOCOL'); return; }
    return budget.seal();
  } });
}
