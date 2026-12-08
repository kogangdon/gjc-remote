import { spawn } from 'node:child_process';
import { types } from 'node:util';

const MAX_ID = 0x7fffffff;
const MAX_NS = (1n << 64n) - 1n;
const INPUT_KEYS = Object.freeze(['hostImageFd', 'uid', 'gid', 'nonce', 'deadlineNs', 'systemctlSha256']);

function invalid() {
  throw new TypeError('invalid private status command host launch');
}

function inputs(value) {
  if (value === null || typeof value !== 'object' || types.isProxy(value) ||
      Object.getPrototypeOf(value) !== Object.prototype) invalid();
  const keys = Reflect.ownKeys(value);
  if (keys.length !== INPUT_KEYS.length || INPUT_KEYS.some((key) => !keys.includes(key))) invalid();
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const result = Object.create(null);
  for (const key of INPUT_KEYS) {
    const descriptor = descriptors[key];
    if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) invalid();
    result[key] = descriptor.value;
  }
  return result;
}

function validId(value) {
  return Number.isSafeInteger(value) && value >= 1 && value <= MAX_ID;
}

/**
 * Private post-admission mechanism ONLY, not authentication or host proof.
 * Trusted bootstrap alone supplies the borrowed hostImageFd: before invocation
 * it must authenticate H and its complete ELF dependency closure (including the
 * interpreter/loader and libraries) under purpose-bound policy and lifetime-
 * protect those same immutable objects before any of that code executes. Protection
 * must persist for the actor's lifetime, not merely until exec or fd closure.
 * The trusted spawn runtime must install the target credentials before the first
 * H/loader instruction; an in-H privilege drop is too late. These checks and
 * spawn's uid/gid options do not prove that deployment/runtime qualification.
 *
 * The descriptor remains caller-owned and must stay valid through this
 * synchronous spawn handoff. It is mapped to child fd4 without reopening a path;
 * this function never closes the borrowed descriptor. The caller must register
 * session observers on the returned ChildProcess immediately, without await.
 * Neither a spawn return nor actor events establish physical settlement or
 * activate any public status entrypoint.
 */
export function spawnStatusCommandHostInternal(options) {
  const { hostImageFd, uid, gid, nonce, deadlineNs, systemctlSha256 } = inputs(options);
  if (process.platform !== 'linux' || !['x64', 'arm64'].includes(process.arch) ||
      !Number.isSafeInteger(hostImageFd) || hostImageFd < 3 || hostImageFd > MAX_ID ||
      !validId(uid) || !validId(gid) ||
      typeof nonce !== 'string' || nonce.length !== 32 || !/^[0-9a-f]{32}$/.test(nonce) ||
      typeof systemctlSha256 !== 'string' || systemctlSha256.length !== 64 ||
      !/^[0-9a-f]{64}$/.test(systemctlSha256) ||
      typeof deadlineNs !== 'bigint' || deadlineNs < 1n || deadlineNs > MAX_NS) invalid();

  const callerUid = process.getuid();
  const callerGid = process.getgid();
  if (callerUid !== process.geteuid() || callerGid !== process.getegid()) invalid();
  // Root must be real/effective root; trusted spawn drops its credentials before
  // exec. Nonroot cannot repair inherited supplementary groups via spawn.
  if (callerUid !== 0 && (callerUid !== uid || callerGid !== gid ||
      process.getgroups().some((group) => group !== gid))) invalid();

  return spawn('/proc/self/fd/4', [
    '--nonce', nonce,
    '--deadline-ns', String(deadlineNs),
    '--executable', '/usr/bin/systemctl',
    '--sha256', systemctlSha256,
    '--host-uid', String(uid),
    '--host-gid', String(gid),
  ], {
    cwd: '/',
    env: { LANG: 'C', LC_ALL: 'C' },
    stdio: ['ignore', 'pipe', 'pipe', 'pipe', hostImageFd],
    uid,
    gid,
    shell: false,
  });
}
