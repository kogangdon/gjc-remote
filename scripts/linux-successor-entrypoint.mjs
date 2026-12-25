import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parseCanonicalJsonBytes } from '../shared/strict-json.js';
import { LINUX_SUCCESSOR_ACTIVATED_SCOPE_FINGERPRINT } from '../native-control/test-fixtures/service-linux-successor-peer.mjs';

// Shared by the two long-lived qualification units (registry and observer).
export const LINUX_SUCCESSOR_NODE = '/opt/gjc-first-install/g003-first-install-v1/controller/runtime/bin/node';
const NODE_SHA256 = 'e9808148eec2028d0274b28cd495aa871c8d0b4982a1f600187664e903f98d0f';
const PLANS = new Map([
  ['gjc-240-b-s1a-02', ['update', 'rollback', 'uninstall']],
  ['gjc-240-b-s1b-01', ['update']],
  ['gjc-240-b-s2-02', ['uninstall']],
]);

export function check(condition) {
  if (!condition) throw new Error('LINUX_SUCCESSOR_ENTRYPOINT_REFUSED');
}

export function exact(value, keys) {
  check(value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.getPrototypeOf(value) === Object.prototype && Reflect.ownKeys(value).length === keys.length);
  return Object.fromEntries(keys.map((key) => {
    const field = Object.getOwnPropertyDescriptor(value, key);
    check(field?.enumerable && Object.hasOwn(field, 'value'));
    return [key, field.value];
  }));
}

/** Require a root-owned regular file whose every ancestor only root can change. */
export function protectedFile(path) {
  check(path.startsWith('/') && realpathSync(path) === path);
  const parts = path.split('/').filter(Boolean);
  let current = '';
  for (const [index, part] of parts.entries()) {
    current = `${current}/${part}`;
    const entry = lstatSync(current, { bigint: true });
    check(!entry.isSymbolicLink() && entry.uid === 0n && (entry.mode & 0o7022n) === 0n &&
      (index === parts.length - 1 ? entry.isFile() && entry.nlink === 1n : entry.isDirectory()));
  }
}

/** Fix the account, Node image and entrypoint before any input is read. */
export function assertPinnedRuntime({ entrypoint, url, uid, gid, groups }) {
  check(process.platform === 'linux' && process.arch === 'x64' && process.execPath === LINUX_SUCCESSOR_NODE &&
    process.argv.length === 2 && process.argv[1] === entrypoint && fileURLToPath(url) === entrypoint &&
    process.getuid() === uid && process.geteuid() === uid && process.getgid() === gid && process.getegid() === gid &&
    process.getgroups().every((group) => groups.includes(group)) &&
    ['NODE_OPTIONS', 'NODE_PATH', 'NODE_V8_COVERAGE', 'NODE_DEBUG'].every((name) => !Object.hasOwn(process.env, name)));
  protectedFile(LINUX_SUCCESSOR_NODE);
  protectedFile(entrypoint);
  protectedFile(fileURLToPath(import.meta.url));
  check(createHash('sha256').update(readFileSync(LINUX_SUCCESSOR_NODE)).digest('hex') === NODE_SHA256);
}

/** Both units load the same plan bytes, fixed before G1 for this exact guest. */
export function parseLinuxSuccessorPlan(bytes) {
  const plan = exact(parseCanonicalJsonBytes(bytes, { maxBytes: 64 * 1024, maxDepth: 8, maxNodes: 256 }),
    ['machineId', 'bootId', 'transactions', 'scopeFingerprint']);
  const expected = PLANS.get(readFileSync('/proc/sys/kernel/hostname', 'ascii').trim());
  check(/^[0-9a-f]{32}$/.test(plan.machineId) && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(plan.bootId) &&
    plan.scopeFingerprint === LINUX_SUCCESSOR_ACTIVATED_SCOPE_FINGERPRINT && Array.isArray(plan.transactions) &&
    expected?.length === plan.transactions.length &&
    expected.every((operation, index) => plan.transactions[index]?.operation === operation));
  return plan;
}
