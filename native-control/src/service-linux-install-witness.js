import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open, opendir, readlink, stat } from 'node:fs/promises';
import { connect } from 'node:net';
import { canonicalJsonBytes, canonicalJsonHash } from '@gjc-remote/shared/strict-json';
import { validateServiceKey } from '@gjc-remote/shared/service-lifecycle-envelope';

// Private first-install evidence, not service authority. The independently
// admitted installer supplies fixed manager/journal and same-daemon-UID actors.
// No request JSON, listener, digest, or authenticated IPC message alone is proof
// that the application registered or answered an application-level PING.
export const LINUX_INSTALL_WITNESS_LIMITS = Object.freeze({
  windowMs: 60_000,
  readMs: 2_000,
  wireBytes: 64 * 1024,
  procBytes: 1024 * 1024,
  imageBytes: 512 * 1024 * 1024,
  descriptors: 4096,
  journalRecords: 256,
  requests: 1024,
});

const HEX = /^[0-9a-f]{64}$/;
const UINT = /^(?:0|[1-9][0-9]{0,19})$/;
const UUID = /^linux:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const INVOCATION = /^[0-9a-f]{32}$/;
const CURSOR = /^[A-Za-z0-9_.:,;+/=-]{1,2048}$/;
const PROCESS_KEYS = ['pid', 'parentPid', 'startTime', 'uid', 'gid', 'groups', 'executable',
  'image', 'bootId', 'netns', 'cgroup', 'socket', 'observedAtNs', 'collectorUid'];
const IMAGE_KEYS = ['device', 'inode', 'size', 'mode', 'uid', 'gid', 'sha256'];
const TUPLE_KEYS = ['localAddress', 'localPort', 'remoteAddress', 'remotePort'];
const TRIAL_KEYS = ['unitName', 'bootId', 'boundaryMs', 'preStartCursor', 'invocationId', 'mainPid',
  'mainStartTime', 'executable', 'owner', 'cgroupPath', 'cgroupIdentity', 'treeFingerprint',
  'cgroupTreeFingerprint', 'cgroupMemberFingerprint', 'transactionFingerprint', 'resourceFingerprint',
  'releaseFingerprint'];
const CLIENTS = new WeakMap();
const REFUSALS = new WeakSet();

function refuse(reason = 'invalid-evidence') {
  const error = new Error('SERVICE_LINUX_INSTALL_WITNESS_REFUSED');
  error.code = 'SERVICE_LINUX_INSTALL_WITNESS_REFUSED';
  error.reason = reason;
  REFUSALS.add(error);
  throw error;
}

function owns(value, key) {
  try { return Object.hasOwn(value, key); } catch { refuse(); }
}

// Inspect descriptors before reading values: hostile getters never become a
// log message, a secret-bearing validation error, or executable input.
function keys(value, expected) {
  try {
    if (value === null || typeof value !== 'object' || Array.isArray(value) ||
        Object.getPrototypeOf(value) !== Object.prototype) refuse();
    const own = Reflect.ownKeys(value);
    if (own.length !== expected.length || own.some((key) => !expected.includes(key))) refuse();
    return Object.fromEntries(expected.map((key) => {
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) refuse();
      return [key, descriptor.value];
    }));
  } catch { refuse(); }
}

function snapshot(value) {
  let count = 0;
  function copy(item, depth) {
    if (++count > 4096 || depth > 12) refuse();
    if (item === null || typeof item === 'boolean') return item;
    if (typeof item === 'number' && Number.isSafeInteger(item)) return item;
    if (typeof item === 'string' && item.length <= 4096) return item;
    if (Array.isArray(item)) {
      if (Object.getPrototypeOf(item) !== Array.prototype || item.length > 512 ||
          Reflect.ownKeys(item).length !== item.length + 1) refuse();
      return Array.from({ length: item.length }, (_, index) => {
        const descriptor = Object.getOwnPropertyDescriptor(item, String(index));
        if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) refuse();
        return copy(descriptor.value, depth + 1);
      });
    }
    if (item && typeof item === 'object') {
      const names = Reflect.ownKeys(item);
      if (names.length > 64 || names.some((name) => typeof name !== 'string' || name.length > 128)) refuse();
      const captured = keys(item, names);
      return Object.fromEntries(names.map((name) => [name, copy(captured[name], depth + 1)]));
    }
    refuse();
  }
  try {
    const result = copy(value, 0);
    if (canonicalJsonBytes(result).length > LINUX_INSTALL_WITNESS_LIMITS.wireBytes) refuse();
    return result;
  } catch { refuse(); }
}

function freeze(value) {
  if (value && typeof value === 'object') {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value;
}

function uint(value, nonzero = false) {
  return typeof value === 'string' && UINT.test(value) && BigInt(value) <= 18446744073709551615n &&
    (!nonzero || value !== '0');
}
function uid(value) { return Number.isSafeInteger(value) && value > 0 && value <= 4294967294; }
function pid(value) { return Number.isSafeInteger(value) && value > 0 && value <= 2147483647; }
function port(value) { return Number.isInteger(value) && value > 0 && value <= 65535; }
function path(value) {
  return typeof value === 'string' && value.startsWith('/') && value.length <= 4096 &&
    !/[\x00-\x1f\x7f]/.test(value) && !value.includes('//') &&
    !value.split('/').some((part) => part === '.' || part === '..') && !value.endsWith(' (deleted)');
}
function same(left, right) { return canonicalJsonHash(left) === canonicalJsonHash(right); }
function checkSignal(signal) { if (signal?.aborted) refuse('observation-cancelled'); }
function physical(value) {
  const result = keys(value, ['device', 'inode']);
  if (!uint(result.device) || !uint(result.inode, true)) refuse();
  return result;
}
function tuple(value) {
  const result = keys(value, TUPLE_KEYS);
  if (result.localAddress !== '127.0.0.1' || result.remoteAddress !== '127.0.0.1' ||
      !port(result.localPort) || !port(result.remotePort)) refuse();
  return result;
}
function reversed(value) {
  return { localAddress: value.remoteAddress, localPort: value.remotePort,
    remoteAddress: value.localAddress, remotePort: value.localPort };
}
function processIdentity(value) {
  const { socket, observedAtNs, collectorUid, ...identity } = value;
  return identity;
}
function validateImage(value) {
  const image = keys(value, IMAGE_KEYS);
  if (!uint(image.device) || !uint(image.inode, true) || !uint(image.size, true) ||
      BigInt(image.size) > BigInt(LINUX_INSTALL_WITNESS_LIMITS.imageBytes) ||
      !Number.isInteger(image.mode) || image.mode < 0 || image.mode > 0xffffffff ||
      (image.mode & 0o170000) !== 0o100000 ||
      !Number.isInteger(image.uid) || image.uid < 0 || !Number.isInteger(image.gid) || image.gid < 0 ||
      typeof image.sha256 !== 'string' || !HEX.test(image.sha256)) refuse();
  return image;
}
function validateProcess(value) {
  const result = keys(snapshot(value), PROCESS_KEYS);
  if (!pid(result.pid) || !Number.isSafeInteger(result.parentPid) || result.parentPid < 0 ||
      !uint(result.startTime, true) || !uid(result.uid) || !Number.isSafeInteger(result.gid) || result.gid < 0 || result.gid > 4294967294 ||
      !Array.isArray(result.groups) || result.groups.length > 256 ||
      result.groups.some((group) => !Number.isInteger(group) || group < 0 || group > 4294967294) ||
      new Set(result.groups).size !== result.groups.length || !path(result.executable) ||
      !UUID.test(result.bootId) || !uint(result.observedAtNs, true) || result.collectorUid !== result.uid) refuse();
  validateImage(result.image);
  physical(result.netns);
  const cgroup = keys(result.cgroup, ['path', 'identity']);
  if (!path(cgroup.path) || !(cgroup.path === '/sys/fs/cgroup' || cgroup.path.startsWith('/sys/fs/cgroup/'))) refuse();
  physical(cgroup.identity);
  if (result.socket !== null) {
    const socket = keys(result.socket, [...TUPLE_KEYS, 'inode', 'fds']);
    tuple(Object.fromEntries(TUPLE_KEYS.map((key) => [key, socket[key]])));
    if (!uint(socket.inode, true) || !Array.isArray(socket.fds) || socket.fds.length < 1 ||
        socket.fds.length > 16 || socket.fds.some((fd) => !Number.isInteger(fd) || fd < 0) ||
        new Set(socket.fds).size !== socket.fds.length) refuse();
  }
  return result;
}

async function boundedRead(file, maximum, signal) {
  checkSignal(signal);
  const handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const bytes = Buffer.alloc(maximum + 1);
    let offset = 0;
    while (offset < bytes.length) {
      checkSignal(signal);
      const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset, null);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    if (offset > maximum) refuse('observation-limit');
    return bytes.subarray(0, offset).toString('utf8');
  } finally { await handle.close(); }
}

function procStat(text, expectedPid) {
  if (!text.startsWith(`${expectedPid} (`)) refuse('process-changed');
  const fields = text.slice(text.lastIndexOf(')') + 2).trim().split(/\s+/);
  if (fields.length < 20 || !['R', 'S', 'D', 'I'].includes(fields[0]) ||
      !/^(?:0|[1-9][0-9]*)$/.test(fields[1]) || !uint(fields[19], true)) refuse('process-changed');
  return { parentPid: Number(fields[1]), startTime: fields[19] };
}

function procStatus(text, expectedUid) {
  function field(name) {
    const matches = text.split('\n').filter((line) => line.startsWith(`${name}:`));
    if (matches.length !== 1) refuse('process-unreadable');
    return matches[0].slice(name.length + 1).trim();
  }
  const ids = field('Uid').split(/\s+/);
  const gids = field('Gid').split(/\s+/);
  if (ids.length !== 4 || ids.some((id) => id !== String(expectedUid)) || gids.length !== 4 ||
      gids.some((gid) => gid !== gids[0]) || !UINT.test(gids[0])) refuse('credentials-changed');
  for (const name of ['CapInh', 'CapPrm', 'CapEff', 'CapAmb']) {
    if (!/^0{16}$/.test(field(name))) refuse('privileged-observer');
  }
  const groups = field('Groups');
  const values = groups === '' ? [] : groups.split(/\s+/);
  if (values.length > 256 || values.some((value) => !UINT.test(value) || BigInt(value) > 4294967294n)) refuse();
  return { gid: Number(gids[0]), groups: [...new Set(values.map(Number))].sort((a, b) => a - b) };
}

function statIdentity(value) { return { device: String(value.dev), inode: String(value.ino) }; }
function stableStat(value) {
  return { ...statIdentity(value), size: String(value.size), mode: String(value.mode),
    uid: String(value.uid), gid: String(value.gid), mtimeNs: String(value.mtimeNs), ctimeNs: String(value.ctimeNs) };
}
async function imageEvidence(file, signal) {
  // /proc/PID/exe is deliberately the kernel's magic link, not a supplied path.
  const handle = await open(file, constants.O_RDONLY);
  try {
    const before = await handle.stat({ bigint: true });
    if (!before.isFile() || before.size <= 0n || before.size > BigInt(LINUX_INSTALL_WITNESS_LIMITS.imageBytes)) refuse('image-unreadable');
    const hash = createHash('sha256');
    const buffer = Buffer.alloc(1024 * 1024);
    let total = 0n;
    for (;;) {
      checkSignal(signal);
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, null);
      if (bytesRead === 0) break;
      total += BigInt(bytesRead);
      if (total > before.size) refuse('image-changed');
      hash.update(buffer.subarray(0, bytesRead));
    }
    const after = await handle.stat({ bigint: true });
    if (total !== before.size || !same(stableStat(before), stableStat(after))) refuse('image-changed');
    return { image: { ...statIdentity(before), size: String(before.size), mode: Number(before.mode),
      uid: Number(before.uid), gid: Number(before.gid), sha256: hash.digest('hex') }, stability: stableStat(before) };
  } finally { await handle.close(); }
}

async function cgroupEvidence(directory, signal) {
  const text = await boundedRead(`${directory}/cgroup`, 16 * 1024, signal);
  const lines = text.trim().split('\n');
  if (lines.length !== 1 || !lines[0].startsWith('0::/')) refuse('cgroup-unavailable');
  const relative = lines[0].slice(3);
  if (!path(relative)) refuse('cgroup-unavailable');
  const fullPath = `/sys/fs/cgroup${relative === '/' ? '' : relative}`;
  const handle = await open(fullPath, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try {
    const metadata = await handle.stat({ bigint: true });
    if (!metadata.isDirectory()) refuse('cgroup-unavailable');
    return { path: fullPath, identity: statIdentity(metadata) };
  } finally { await handle.close(); }
}

async function socketEvidence(directory, expectedUid, expectedTuple, signal) {
  const text = await boundedRead(`${directory}/net/tcp`, LINUX_INSTALL_WITNESS_LIMITS.procBytes, signal);
  const expected = tuple(expectedTuple);
  const endpoint = (number) => `0100007F:${number.toString(16).padStart(4, '0').toUpperCase()}`;
  const rows = text.trim().split('\n').slice(1).map((line) => line.trim().split(/\s+/));
  const found = rows.filter((row) => row[1] === endpoint(expected.localPort) &&
    row[2] === endpoint(expected.remotePort));
  if (found.length !== 1 || found[0][3] !== '01' || found[0][7] !== String(expectedUid) ||
      !uint(found[0][9], true)) refuse('socket-changed');
  const inode = found[0][9];
  const fds = [];
  const entries = await opendir(`${directory}/fd`);
  let count = 0;
  try {
    for (;;) {
      checkSignal(signal);
      const entry = await entries.read();
      if (entry === null) break;
      if (++count > LINUX_INSTALL_WITNESS_LIMITS.descriptors) refuse('observation-limit');
      if (!/^(?:0|[1-9][0-9]*)$/.test(entry.name)) refuse();
      let target;
      try { target = await readlink(`${directory}/fd/${entry.name}`); } catch (error) {
        if (error?.code === 'ENOENT') continue;
        throw error;
      }
      if (target === `socket:[${inode}]`) fds.push(Number(entry.name));
    }
  } finally { await entries.close(); }
  if (fds.length < 1 || fds.length > 16) refuse('socket-unattributed');
  for (const fd of fds) {
    if (await readlink(`${directory}/fd/${fd}`) !== `socket:[${inode}]`) refuse('socket-changed');
  }
  return { ...expected, inode, fds: fds.sort((a, b) => a - b) };
}

/** Fixed-code same-UID read-only actor. No root, tracing, child, or native capability. */
export async function readLinuxInstallSocketEvidence(options) {
  try {
    const { pid: targetPid, expectedUid, socket, signal } = keys(options,
      owns(options, 'signal') ? ['pid', 'expectedUid', 'socket', 'signal'] : ['pid', 'expectedUid', 'socket']);
    if (process.platform !== 'linux' || typeof process.getuid !== 'function' ||
        !uid(expectedUid) || process.getuid() !== expectedUid || process.geteuid() !== expectedUid || !pid(targetPid)) {
      refuse('nonroot-same-uid-required');
    }
    const directory = `/proc/${targetPid}`;
    const self = procStatus(await boundedRead('/proc/self/status', 32 * 1024, signal), expectedUid);
    const before = procStat(await boundedRead(`${directory}/stat`, 16 * 1024, signal), targetPid);
    const credentials = procStatus(await boundedRead(`${directory}/status`, 32 * 1024, signal), expectedUid);
    const executable = await readlink(`${directory}/exe`);
    if (!path(executable)) refuse('image-changed');
    const { image, stability } = await imageEvidence(`${directory}/exe`, signal);
    const netnsLink = await readlink(`${directory}/ns/net`);
    if (!/^net:\[[1-9][0-9]*\]$/.test(netnsLink)) refuse('namespace-unavailable');
    const netns = statIdentity(await stat(`${directory}/ns/net`, { bigint: true }));
    const cgroup = await cgroupEvidence(directory, signal);
    const bootId = `linux:${(await boundedRead('/proc/sys/kernel/random/boot_id', 64, signal)).trim()}`;
    const observedSocket = socket === null ? null : await socketEvidence(directory, expectedUid, socket, signal);
    const after = procStat(await boundedRead(`${directory}/stat`, 16 * 1024, signal), targetPid);
    if (!same(before, after) || executable !== await readlink(`${directory}/exe`) ||
        !same(credentials, procStatus(await boundedRead(`${directory}/status`, 32 * 1024, signal), expectedUid)) ||
        !same(netns, statIdentity(await stat(`${directory}/ns/net`, { bigint: true }))) ||
        netnsLink !== await readlink(`${directory}/ns/net`) ||
        !same(cgroup, await cgroupEvidence(directory, signal)) ||
        bootId !== `linux:${(await boundedRead('/proc/sys/kernel/random/boot_id', 64, signal)).trim()}`) refuse('process-changed');
    const imageAfter = await stat(`${directory}/exe`, { bigint: true });
    if (!same(stability, stableStat(imageAfter))) refuse('image-changed');
    if (socket !== null && !same(observedSocket, await socketEvidence(directory, expectedUid, socket, signal))) refuse('socket-changed');
    checkSignal(signal);
    if (!same(self, procStatus(await boundedRead('/proc/self/status', 32 * 1024, signal), expectedUid))) refuse('credentials-changed');
    return freeze(validateProcess({ pid: targetPid, ...before, uid: expectedUid, ...credentials, executable,
      image, bootId, netns, cgroup, socket: observedSocket, observedAtNs: String(process.hrtime.bigint()), collectorUid: expectedUid }));
  } catch (error) {
    if (REFUSALS.has(error)) throw error;
    refuse('observation-unavailable');
  }
}

// Separate from HOST_TOKEN. A per-operation random challenge and explicit
// purpose authenticate both directions; neither MAC nor hashes attest PONG.
export function createLinuxInstallPeerAuthenticator(key) {
  if (!Buffer.isBuffer(key) || key.length !== 32) refuse('ipc-configuration');
  const privateKey = Buffer.from(key);
  const mac = (purpose, value) => createHmac('sha256', privateKey)
    .update(`gjc-linux-first-install-peer/v1:${purpose}\n`).update(canonicalJsonBytes(value)).digest('hex');
  const check = (purpose, value, signature) => typeof signature === 'string' && HEX.test(signature) &&
    timingSafeEqual(Buffer.from(signature, 'hex'), Buffer.from(mac(purpose, value), 'hex'));
  return Object.freeze({
    request: (body) => ({ body, mac: mac('request', body) }),
    response: (body) => ({ body, mac: mac('response', body) }),
    verifyRequest: (envelope) => {
      const value = keys(snapshot(envelope), ['body', 'mac']);
      const body = keys(value.body, ['schemaVersion', 'operation', 'operationId', 'challenge']);
      if (body.schemaVersion !== 1 || !['arm', 'observe'].includes(body.operation) ||
          !HEX.test(body.operationId) || !HEX.test(body.challenge) || !check('request', body, value.mac)) refuse('ipc-authentication');
      return body;
    },
    verifyResponse: (envelope, request) => {
      const value = keys(snapshot(envelope), ['body', 'mac']);
      const body = keys(value.body, ['schemaVersion', 'operation', 'operationId', 'challenge', 'ok', 'evidence']);
      if (body.schemaVersion !== 1 || body.operation !== request.operation || body.operationId !== request.operationId ||
          body.challenge !== request.challenge || body.ok !== true || !check('response', body, value.mac)) refuse('ipc-authentication');
      return body.evidence;
    },
  });
}

export function createLinuxInstallPeerClient(options) {
  const { socketPath, key } = keys(options, ['socketPath', 'key']);
  if (!path(socketPath) || Buffer.byteLength(socketPath) > 100) refuse('ipc-configuration');
  const auth = createLinuxInstallPeerAuthenticator(key);
  let requests = 0;
  let ipcIdentity = null;
  const client = Object.freeze({
    async request(operation, operationId, signal) {
      if (!['arm', 'observe'].includes(operation) || !HEX.test(operationId) ||
          ++requests > LINUX_INSTALL_WITNESS_LIMITS.requests) refuse('ipc-limit');
      checkSignal(signal);
      const before = await lstat(socketPath, { bigint: true }).catch(() => refuse('ipc-unavailable'));
      const parentPath = socketPath.slice(0, socketPath.lastIndexOf('/')) || '/';
      const parent = await lstat(parentPath, { bigint: true }).catch(() => refuse('ipc-unavailable'));
      if (!before.isSocket() || (before.mode & 0o777n) !== 0o600n || before.uid === 0n ||
          !parent.isDirectory() || parent.uid !== before.uid || (parent.mode & 0o777n) !== 0o700n) refuse('ipc-configuration');
      if (ipcIdentity !== null && !same(ipcIdentity, stableStat(before))) refuse('ipc-replaced');
      ipcIdentity = stableStat(before);
      const body = { schemaVersion: 1, operation, operationId, challenge: randomBytes(32).toString('hex') };
      const response = await new Promise((resolve, reject) => {
        const socket = connect({ path: socketPath });
        let bytes = Buffer.alloc(0);
        let settled = false;
        const finish = (error, result) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          signal?.removeEventListener('abort', aborted);
          socket.destroy();
          if (error) reject(error); else resolve(result);
        };
        const aborted = () => finish(new Error('cancelled'));
        const timer = setTimeout(() => finish(new Error('deadline')), LINUX_INSTALL_WITNESS_LIMITS.readMs);
        signal?.addEventListener('abort', aborted, { once: true });
        socket.on('error', () => finish(new Error('unavailable')));
        socket.on('end', () => finish(new Error('incomplete')));
        socket.on('close', () => finish(new Error('incomplete')));
        socket.on('connect', () => socket.write(Buffer.concat([canonicalJsonBytes(auth.request(body)), Buffer.from('\n')])));
        socket.on('data', (chunk) => {
          if (bytes.length + chunk.length > LINUX_INSTALL_WITNESS_LIMITS.wireBytes) return finish(new Error('limit'));
          bytes = Buffer.concat([bytes, chunk]);
          const newline = bytes.indexOf(10);
          if (newline < 0) return;
          if (newline !== bytes.length - 1) return finish(new Error('framing'));
          try {
            const wire = bytes.subarray(0, newline);
            const envelope = JSON.parse(wire.toString('utf8'));
            if (!canonicalJsonBytes(envelope).equals(wire)) return finish(new Error('framing'));
            finish(null, auth.verifyResponse(envelope, body));
          }
          catch { finish(new Error('authentication')); }
        });
      }).catch(() => refuse('ipc-unavailable'));
      const after = await lstat(socketPath, { bigint: true }).catch(() => refuse('ipc-unavailable'));
      if (!same(stableStat(before), stableStat(after))) refuse('ipc-replaced');
      checkSignal(signal);
      return freeze(snapshot(response));
    },
  });
  CLIENTS.set(client, { socketPath });
  return client;
}

function validateTrial(value, binding) {
  const trial = keys(snapshot(value), TRIAL_KEYS);
  if (trial.unitName !== binding.unitName || !UUID.test(trial.bootId) || !INVOCATION.test(trial.invocationId) ||
      !Number.isSafeInteger(trial.boundaryMs) || trial.boundaryMs < 0 ||
      !(trial.preStartCursor === null || trial.preStartCursor === '' ||
        (typeof trial.preStartCursor === 'string' && CURSOR.test(trial.preStartCursor))) ||
      !pid(trial.mainPid) || trial.mainPid === binding.peerIdentity.pid || !uint(trial.mainStartTime, true) || !path(trial.executable) ||
      trial.owner !== `uid:${binding.daemonUid}` || !path(trial.cgroupPath) ||
      !['treeFingerprint', 'cgroupTreeFingerprint', 'cgroupMemberFingerprint', 'transactionFingerprint',
        'resourceFingerprint', 'releaseFingerprint'].every((key) => HEX.test(trial[key])) ||
      trial.releaseFingerprint !== binding.releaseFingerprint || trial.resourceFingerprint !== binding.resourceFingerprint) refuse('trial-mismatch');
  physical(trial.cgroupIdentity);
  return freeze(trial);
}

function validateJournal(value, trial, binding, resourceFingerprint, requireRecords) {
  const evidence = keys(snapshot(value), ['manager', 'originalBoundary', 'journalRecords']);
  const manager = keys(evidence.manager, ['unitName', 'bootId', 'invocationId', 'mainPid', 'activeState',
    'subState', 'cgroupPath', 'cgroupIdentity', 'releaseFingerprint', 'configurationFingerprint',
    'resourceFingerprint', 'transactionFingerprint']);
  const expected = { unitName: trial.unitName, bootId: trial.bootId, invocationId: trial.invocationId,
    mainPid: trial.mainPid, activeState: 'active', subState: 'running', cgroupPath: trial.cgroupPath,
    cgroupIdentity: trial.cgroupIdentity, releaseFingerprint: binding.releaseFingerprint,
    configurationFingerprint: binding.configurationFingerprint, resourceFingerprint,
    transactionFingerprint: trial.transactionFingerprint };
  if (!same(manager, expected)) refuse('trial-mismatch');
  const boundary = keys(evidence.originalBoundary, ['preStartCursor', 'boundaryMs', 'bootId']);
  if (!same(boundary, { preStartCursor: trial.preStartCursor, boundaryMs: trial.boundaryMs, bootId: trial.bootId })) refuse('journal-boundary-lost');
  const records = evidence.journalRecords;
  if (!Array.isArray(records) || records.length > LINUX_INSTALL_WITNESS_LIMITS.journalRecords ||
      (requireRecords && records.length === 0)) refuse('journal-unavailable');
  const cursors = new Set();
  let last = 0n;
  for (const value of records) {
    const record = keys(value, ['cursor', 'unitName', 'bootId', 'invocationId', 'pid', 'realtimeMs', 'monotonicUsec']);
    if (typeof record.cursor !== 'string' || !CURSOR.test(record.cursor) || record.cursor === trial.preStartCursor || cursors.has(record.cursor) ||
        record.unitName !== trial.unitName || record.bootId !== trial.bootId ||
        record.invocationId !== trial.invocationId || record.pid !== trial.mainPid ||
        !Number.isSafeInteger(record.realtimeMs) || record.realtimeMs < trial.boundaryMs ||
        !uint(record.monotonicUsec, true) || BigInt(record.monotonicUsec) < last ||
        BigInt(record.monotonicUsec) * 1000n > process.hrtime.bigint()) refuse('journal-mismatch');
    cursors.add(record.cursor);
    last = BigInt(record.monotonicUsec);
  }
  return evidence;
}

/**
 * arm() precedes systemctl start. observeApplication is the service controller's existing
 * callback; null means only "still waiting for this operation's PONG".
 * revalidate(trial, 'trial'|'final-restart-armed') is awaited immediately before
 * restart-policy publication and enablement respectively. close() retires only
 * this observer, never its independently owned peer or installed dependencies.
 */
export function createLinuxInstallWitness(options) {
  const { peerClient, binding: input, captureTrialEvidence, captureSocketEvidence = readLinuxInstallSocketEvidence } = keys(options,
    owns(options, 'captureSocketEvidence')
      ? ['peerClient', 'binding', 'captureTrialEvidence', 'captureSocketEvidence']
      : ['peerClient', 'binding', 'captureTrialEvidence']);
  if (!CLIENTS.has(peerClient) || typeof captureTrialEvidence !== 'function' || typeof captureSocketEvidence !== 'function') refuse();
  const binding = keys(snapshot(input), ['unitName', 'daemonUid', 'peerIdentity', 'releaseFingerprint',
    'configurationFingerprint', 'resourceFingerprint', 'restartArmedResourceFingerprint', 'daemonImage']);
  if (typeof binding.unitName !== 'string' || !binding.unitName.startsWith('gjc-remote-daemon@') ||
      !binding.unitName.endsWith('.service') || !uid(binding.daemonUid) ||
      binding.resourceFingerprint === binding.restartArmedResourceFingerprint ||
      !['releaseFingerprint', 'configurationFingerprint', 'resourceFingerprint', 'restartArmedResourceFingerprint']
        .every((key) => HEX.test(binding[key]))) refuse();
  try { validateServiceKey(binding.unitName.slice('gjc-remote-daemon@'.length, -'.service'.length), 'daemon'); } catch { refuse(); }
  binding.peerIdentity = validateProcess(binding.peerIdentity);
  binding.daemonImage = validateImage(binding.daemonImage);
  if (binding.peerIdentity.uid === binding.daemonUid || binding.peerIdentity.socket !== null) refuse('peer-role-mismatch');
  freeze(binding);
  const operationId = randomBytes(32).toString('hex');
  const cancellation = new AbortController();
  let startedAt = null;
  let armed = false;
  let closed = false;
  let busy = false;
  let savedTrial = null;
  let savedSocket = null;
  let savedClientSocket = null;
  let savedDaemon = null;
  let requiredJournalRecord = null;
  let restartArmed = false;
  let lastPeerTick = 0n;
  let lastDaemonTick = 0n;
  let acceptedReceipt = null;
  let startup = null;
  let preEnable = null;

  function current() {
    if (closed || cancellation.signal.aborted) refuse('observation-cancelled');
    const now = process.hrtime.bigint();
    if (startedAt !== null && now >= startedAt + BigInt(LINUX_INSTALL_WITNESS_LIMITS.windowMs) * 1_000_000n) {
      closed = true;
      cancellation.abort();
      refuse('witness-expired');
    }
    return now;
  }
  async function bounded(action) {
    current();
    const controller = new AbortController();
    const aborted = () => controller.abort();
    cancellation.signal.addEventListener('abort', aborted, { once: true });
    let timer;
    try {
      const result = await Promise.race([
        Promise.resolve().then(() => action(controller.signal)),
        new Promise((_, reject) => { timer = setTimeout(() => {
          controller.abort();
          reject(new Error('deadline'));
        }, LINUX_INSTALL_WITNESS_LIMITS.readMs); }),
      ]);
      current();
      return result;
    } catch (error) {
      if (REFUSALS.has(error)) throw error;
      refuse('observation-unavailable');
    } finally {
      clearTimeout(timer);
      controller.abort();
      cancellation.signal.removeEventListener('abort', aborted);
    }
  }
  function peerEvidence(value, initial = false) {
    const evidence = keys(snapshot(value), ['schemaVersion', 'operationId', 'armedAtNs', 'snapshotAtNs',
      'state', 'socketGeneration', 'events', 'peer']);
    const now = current();
    if (evidence.schemaVersion !== 1 || evidence.operationId !== operationId || !uint(evidence.armedAtNs, true) ||
        !uint(evidence.snapshotAtNs, true) || BigInt(evidence.armedAtNs) < startedAt ||
        BigInt(evidence.snapshotAtNs) < BigInt(evidence.armedAtNs) || BigInt(evidence.snapshotAtNs) <= lastPeerTick ||
        BigInt(evidence.snapshotAtNs) > now || !['armed', 'registered', 'pong'].includes(evidence.state)) refuse('peer-replaced');
    const peer = validateProcess(evidence.peer);
    if (!same(processIdentity(peer), processIdentity(binding.peerIdentity)) ||
        BigInt(peer.observedAtNs) < BigInt(evidence.armedAtNs) ||
        BigInt(peer.observedAtNs) > BigInt(evidence.snapshotAtNs)) refuse('peer-replaced');
    if (initial || evidence.state === 'armed') {
      if (evidence.state !== 'armed' || evidence.socketGeneration !== null || evidence.events !== null || peer.socket !== null || savedSocket !== null) refuse('prior-socket');
    } else {
      if (evidence.socketGeneration !== 1 || peer.socket === null) refuse('socket-replaced');
      const events = keys(evidence.events, ['registeredAtNs', 'registerOkAtNs', 'pingAtNs', 'pongAtNs']);
      let tick = BigInt(evidence.armedAtNs);
      let missing = false;
      for (const key of ['registeredAtNs', 'registerOkAtNs', 'pingAtNs', 'pongAtNs']) {
        const value = events[key];
        if (value === null) { missing = true; continue; }
        if (missing || !uint(value, true) || BigInt(value) <= tick || BigInt(value) > BigInt(evidence.snapshotAtNs)) refuse('peer-sequence');
        tick = BigInt(value);
      }
      if (events.registeredAtNs === null || (evidence.state === 'pong') !== (events.pongAtNs !== null)) refuse('peer-sequence');
      if (savedSocket !== null && !same(savedSocket, peer.socket)) refuse('socket-replaced');
      savedSocket = peer.socket;
    }
    lastPeerTick = BigInt(evidence.snapshotAtNs);
    return { ...evidence, peer };
  }
  async function exclusive(action) {
    if (busy) refuse('concurrent-observation');
    busy = true;
    try { return await action(); } catch (error) {
      closed = true;
      cancellation.abort();
      if (REFUSALS.has(error)) throw error;
      refuse('observation-unavailable');
    } finally { busy = false; }
  }
  async function observe(inputTrial, phase, requireAccepted) {
    return exclusive(async () => {
      current();
      if (!armed || !['trial', 'final-restart-armed'].includes(phase) ||
          (restartArmed && phase !== 'final-restart-armed') || (requireAccepted && acceptedReceipt === null)) refuse('not-armed');
      const trial = validateTrial(inputTrial, binding);
      if (savedTrial !== null && !same(trial, savedTrial)) refuse('trial-replaced');
      savedTrial = trial;
      const peer = peerEvidence(await bounded((signal) => peerClient.request('observe', operationId, signal)));
      const socket = peer.peer.socket === null ? null : reversed(peer.peer.socket);
      const daemon = validateProcess(await bounded((signal) => captureSocketEvidence({ pid: trial.mainPid,
        expectedUid: binding.daemonUid, socket, signal })));
      if (BigInt(daemon.observedAtNs) < startedAt || BigInt(daemon.observedAtNs) <= lastDaemonTick ||
          BigInt(daemon.observedAtNs) > current()) refuse('stale-process-observation');
      lastDaemonTick = BigInt(daemon.observedAtNs);
      if (daemon.pid !== trial.mainPid || daemon.startTime !== trial.mainStartTime || daemon.uid !== binding.daemonUid ||
          daemon.executable !== trial.executable || daemon.bootId !== trial.bootId || daemon.bootId !== peer.peer.bootId ||
          !same(daemon.image, binding.daemonImage) ||
          daemon.cgroup.path !== trial.cgroupPath || !same(daemon.cgroup.identity, trial.cgroupIdentity) ||
          !same(daemon.netns, peer.peer.netns) ||
          (savedDaemon !== null && !same(processIdentity(daemon), savedDaemon))) refuse('process-replaced');
      if (socket === null ? daemon.socket !== null : daemon.socket === null ||
          !same(tuple(Object.fromEntries(TUPLE_KEYS.map((key) => [key, daemon.socket[key]]))), socket)) refuse('socket-unattributed');
      if (daemon.socket !== null) {
        if (daemon.socket.inode === peer.peer.socket.inode ||
            (savedClientSocket !== null && !same(savedClientSocket, daemon.socket))) refuse('socket-replaced');
        savedClientSocket = daemon.socket;
      }
      savedDaemon = processIdentity(daemon);
      const resource = phase === 'trial' ? binding.resourceFingerprint : binding.restartArmedResourceFingerprint;
      const journal = validateJournal(await bounded((signal) => captureTrialEvidence(trial, { signal, phase })),
        trial, binding, resource, peer.state === 'pong' || requireAccepted);
      if (requiredJournalRecord !== null && !journal.journalRecords.some((record) => same(record, requiredJournalRecord))) refuse('journal-boundary-lost');
      if (peer.state !== 'pong') {
        if (requireAccepted) refuse('pong-lost');
        return null;
      }
      // The process/journal reads may have awaited. Re-authenticate a NEW peer
      // challenge and re-read the exact client fd/inode immediately before
      // publishing. Late or replayed work cannot manufacture a receipt.
      const finalPeer = peerEvidence(await bounded((signal) => peerClient.request('observe', operationId, signal)));
      if (finalPeer.state !== 'pong' || !same(peer.events, finalPeer.events) || !same(peer.peer.socket, finalPeer.peer.socket)) refuse('socket-replaced');
      const finalDaemon = validateProcess(await bounded((signal) => captureSocketEvidence({ pid: trial.mainPid,
        expectedUid: binding.daemonUid, socket, signal })));
      if (BigInt(finalDaemon.observedAtNs) <= lastDaemonTick || BigInt(finalDaemon.observedAtNs) > current()) refuse('stale-process-observation');
      lastDaemonTick = BigInt(finalDaemon.observedAtNs);
      if (!same(processIdentity(daemon), processIdentity(finalDaemon)) || !same(daemon.socket, finalDaemon.socket)) refuse('process-replaced');
      const finalJournal = validateJournal(await bounded((signal) => captureTrialEvidence(trial, { signal, phase })), trial, binding, resource, true);
      const required = requiredJournalRecord ?? journal.journalRecords[0];
      if (!finalJournal.journalRecords.some((record) => same(record, required))) refuse('journal-boundary-lost');
      const lastPeer = peerEvidence(await bounded((signal) => peerClient.request('observe', operationId, signal)));
      if (lastPeer.state !== 'pong' || !same(finalPeer.events, lastPeer.events) ||
          !same(finalPeer.peer.socket, lastPeer.peer.socket)) refuse('socket-replaced');
      const observedAtNs = String(current());
      const receipt = freeze({ schemaVersion: 1, kind: 'gjc-linux-install-application-witness/v1', operationId,
        unitName: trial.unitName, releaseFingerprint: binding.releaseFingerprint,
        configurationFingerprint: binding.configurationFingerprint, transactionFingerprint: trial.transactionFingerprint,
        resourceFingerprint: resource, bootId: trial.bootId, invocationId: trial.invocationId,
        originalBoundaryFingerprint: canonicalJsonHash(journal.originalBoundary),
        journalEvidenceFingerprint: canonicalJsonHash(finalJournal), daemon: processIdentity(finalDaemon),
        peer: processIdentity(finalPeer.peer), clientSocket: finalDaemon.socket, peerSocket: finalPeer.peer.socket,
        socketGeneration: finalPeer.socketGeneration, events: finalPeer.events, observedAtNs,
        expiresAtNs: String(startedAt + BigInt(LINUX_INSTALL_WITNESS_LIMITS.windowMs) * 1_000_000n) });
      acceptedReceipt = receipt;
      // The startup proof binds the first successful observation. Later
      // revalidations must not replace its original journal and receipt.
      if (phase === 'trial' && !requireAccepted && startup === null) {
        startup = freeze({ trial, applicationWitness: receipt, journalEvidence: finalJournal });
      }
      if (phase === 'final-restart-armed' && preEnable === null) {
        preEnable = freeze({ preEnableWitness: receipt, preEnableJournalEvidence: finalJournal });
      }
      requiredJournalRecord = required;
      if (phase === 'final-restart-armed') restartArmed = true;
      return freeze({ applicationEvidenceFingerprint: canonicalJsonHash(receipt), connectivityObservation: 'startup-only' });
    });
  }
  return Object.freeze({
    async arm() {
      return exclusive(async () => {
        if (armed || startedAt !== null) refuse('already-armed');
        startedAt = current();
        const ipc = await lstat(CLIENTS.get(peerClient).socketPath, { bigint: true });
        if (ipc.uid !== BigInt(binding.peerIdentity.uid)) refuse('peer-role-mismatch');
        peerEvidence(await bounded((signal) => peerClient.request('arm', operationId, signal)), true);
        armed = true;
      });
    },
    observeApplication: (trial) => observe(trial, 'trial', false),
    revalidate: (trial, phase = 'trial') => observe(trial, phase, true),
    receipt() { current(); return acceptedReceipt; },
    startupObservation() {
      if (closed || !startup || !preEnable) return null;
      return Object.freeze({ ...startup, ...preEnable });
    },
    close() { closed = true; acceptedReceipt = null; startup = null; preEnable = null; cancellation.abort(); },
  });
}
