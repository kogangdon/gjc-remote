import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { constants } from 'node:fs';
import { chmod, lstat, open, opendir, readFile, readlink, stat, unlink } from 'node:fs/promises';
import { connect, createServer } from 'node:net';
import { HostRegistry } from '../../bot/src/host-registry.js';
import { serviceKeyForTarget } from '@gjc-remote/shared/service-lifecycle-envelope';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import {
  createLinuxInstallPeerAuthenticator,
  LINUX_INSTALL_WITNESS_LIMITS,
  readLinuxInstallSocketEvidence,
} from '../src/service-linux-install-witness.js';

// Fixture-owner API for the isolated `gjc-issue240-successor` qualification.
// One registry lives from before G1 and admits at most three daemon epochs.
// It loads no code, opens no store, calls no systemd and sends no signal. The
// first-install fixture and its single-trial guard are deliberately untouched.
//
// Failure model. Connection-level faults latch the registry for good: an
// unannounced or non-normal close, a socket error, a duplicate or early
// connection, a startup window without application PONG, no normal close
// within 35 seconds of an announced stop, and an authenticated observer
// report of a forced or late exit. A request with a wrong key, scope,
// transaction or order, or a replayed challenge, is refused without changing
// state: a party without the keys cannot change registry state through the
// control protocol. The control socket is 0600 in a 0700 directory, so only
// the same UID reaches it at all, and each control request counts against a
// request budget before it is authenticated. Late callbacks of a retired
// epoch are ignored. Malformed, binary, oversized or repeated REGISTER
// frames and failed sends on the accepted connection also latch. For a
// malformed, binary or repeated REGISTER frame the real registry already
// closes the connection, which latches as an unannounced close, so those
// three checks are a second line that the loopback tests cannot tell apart
// from the first. The 16 KiB size limit is the fixture's own: the registry
// accepts far larger frames.
//
// An observer acknowledgement is authenticated input from a separate key. Its
// exit, quiet and sample-gap ticks are the observer's own statements; the
// registry only checks them against its own clock where noted. All ticks are
// CLOCK_MONOTONIC nanoseconds of this boot, as read by
// process.hrtime.bigint(); another unit or clock is refused. It is not OS
// evidence here: the observer must retain what it commits to. The registry
// cannot see a SIGKILL that follows a normal close frame, and the daemon also
// sends close(1000) from its fatal-error path, so `forced` is the only channel
// for that fact.
//
// Operating assumptions for the long-lived run: the heartbeat (250 ms, 2 s
// timeout) applies from before G1 until the last epoch, and any other local
// process that connects once to the loopback listener ends the run. Both fail
// closed. The guest must have no other local principal.
export const LINUX_SUCCESSOR_GUEST = 'gjc-issue240-successor';
export const LINUX_SUCCESSOR_PEER_LIMITS = Object.freeze({
  trials: 3, stopNs: 35_000_000_000n, quietNs: 30_000_000_000n, sampleGapNs: 1_000_000_000n,
});
const WINDOW_NS = BigInt(LINUX_INSTALL_WITNESS_LIMITS.windowMs) * 1_000_000n;
const HEX = /^[0-9a-f]{64}$/;
const TICK = /^(?:0|[1-9][0-9]{0,19})$/;
const PLAN = ['update', 'rollback', 'uninstall'];
const EVENTS = ['registeredAtNs', 'registerOkAtNs', 'pingAtNs', 'pongAtNs'];

function refused() {
  const error = new Error('SERVICE_LINUX_SUCCESSOR_PEER_REFUSED');
  error.code = 'SERVICE_LINUX_SUCCESSOR_PEER_REFUSED';
  throw error;
}
function exact(value, names) {
  if (value === null || typeof value !== 'object' || Array.isArray(value) ||
      Object.getPrototypeOf(value) !== Object.prototype || Reflect.ownKeys(value).length !== names.length) refused();
  const result = {};
  for (const name of names) {
    const descriptor = Object.getOwnPropertyDescriptor(value, name);
    if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) refused();
    result[name] = descriptor.value;
  }
  return result;
}
const now = () => process.hrtime.bigint();
const digest = (value) => createHash('sha256').update(canonicalJsonBytes(value)).digest('hex');
const identity = (value) => `${value.dev}:${value.ino}`;
function tick(value) {
  if (typeof value !== 'string' || !TICK.test(value)) refused();
  return BigInt(value);
}

// Separate domains per channel and direction. A G1 key, the transition key and
// the observer key cannot authenticate one another's requests or responses.
function authenticator(channel, key) {
  const secret = Buffer.from(key);
  const mac = (purpose, body) => createHmac('sha256', secret)
    .update(`gjc-linux-successor-peer/v1:${channel}-${purpose}\n`).update(canonicalJsonBytes(body)).digest('hex');
  return Object.freeze({
    seal: (purpose, body) => ({ channel, body, mac: mac(purpose, body) }),
    check: (purpose, body, value) => typeof value === 'string' && HEX.test(value) &&
      timingSafeEqual(Buffer.from(value, 'hex'), Buffer.from(mac(purpose, body), 'hex')),
  });
}

function exchange(socketPath, envelope) {
  return new Promise((resolve, reject) => {
    const socket = connect({ path: socketPath });
    let bytes = Buffer.alloc(0);
    let settled = false;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      if (error) reject(error); else resolve(value);
    };
    const timer = setTimeout(() => finish(new Error('deadline')), LINUX_INSTALL_WITNESS_LIMITS.readMs);
    socket.on('error', () => finish(new Error('unavailable')));
    socket.on('close', () => finish(new Error('incomplete')));
    socket.on('connect', () => socket.write(Buffer.concat([canonicalJsonBytes(envelope), Buffer.from('\n')])));
    socket.on('data', (chunk) => {
      if (bytes.length + chunk.length > LINUX_INSTALL_WITNESS_LIMITS.wireBytes) return finish(new Error('limit'));
      bytes = Buffer.concat([bytes, chunk]);
      const newline = bytes.indexOf(10);
      if (newline < 0) return;
      try {
        const wire = bytes.subarray(0, newline);
        const value = JSON.parse(wire.toString('utf8'));
        if (newline !== bytes.length - 1 || !canonicalJsonBytes(value).equals(wire)) throw new Error('framing');
        finish(null, value);
      } catch { finish(new Error('framing')); }
    });
  });
}

const ipcFacts = (value) => [value.dev, value.ino, value.uid, value.mode].join(':');

/** Caller side of one successor channel. The scope is the one the peer reported at start. */
export function createLinuxSuccessorPeerClient(options) {
  const { socketPath, channel, key, scope } = exact(options, ['socketPath', 'channel', 'key', 'scope']);
  if (!['transition', 'observer'].includes(channel) || !Buffer.isBuffer(key) || key.length !== 32 ||
      typeof socketPath !== 'string' || !socketPath.startsWith('/') || Buffer.byteLength(socketPath) > 100) refused();
  const auth = authenticator(channel, key);
  const seal = (operation, fields = {}) => auth.seal('request',
    { ...fields, schemaVersion: 1, operation, scope, challenge: randomBytes(32).toString('hex') });
  let ipc = null;
  // Same private-socket checks as the first-install client. A replaced socket
  // could not forge a response, but it could delay an authenticated request.
  async function checkSocket() {
    const current = await lstat(socketPath, { bigint: true });
    const parent = await lstat(socketPath.slice(0, socketPath.lastIndexOf('/')) || '/', { bigint: true });
    if (!current.isSocket() || (current.mode & 0o777n) !== 0o600n || current.uid === 0n || !parent.isDirectory() ||
        parent.uid !== current.uid || (parent.mode & 0o777n) !== 0o700n ||
        (ipc !== null && ipc !== ipcFacts(current))) refused();
    ipc = ipcFacts(current);
  }
  async function send(envelope) {
    try {
      await checkSocket();
      const response = exact(await exchange(socketPath, envelope), ['channel', 'body', 'mac']);
      await checkSocket();
      const { ok, result, ...echo } = response.body ?? {};
      if (response.channel !== channel || !auth.check('response', response.body, response.mac) || ok !== true ||
          digest(echo) !== digest(envelope.body)) refused();
      return result;
    } catch { refused(); }
  }
  return Object.freeze({ seal, send, request: (operation, fields) => send(seal(operation, fields)) });
}

async function checkInheritedHandles() {
  const directory = await opendir('/proc/self/fd');
  let count = 0;
  try {
    for (;;) {
      const entry = await directory.read();
      if (entry === null) break;
      if (++count > LINUX_INSTALL_WITNESS_LIMITS.descriptors || !/^(?:0|[1-9][0-9]*)$/.test(entry.name)) refused();
      let target;
      try { target = await readlink(`/proc/self/fd/${entry.name}`); } catch (error) {
        if (error?.code === 'ENOENT') continue;
        throw error;
      }
      if (target.startsWith('socket:[') && Number(entry.name) > 2) refused();
      if (!target.startsWith('/')) continue;
      const flags = /^flags:\s+([0-7]+)$/m.exec(await readFile(`/proc/self/fdinfo/${entry.name}`, 'utf8'));
      if (!flags) refused();
      if ((Number.parseInt(flags[1], 8) & 3) !== constants.O_RDONLY) {
        // No inherited writable store or release file, including on fd 1/2.
        const metadata = await stat(`/proc/self/fd/${entry.name}`);
        if (Number(entry.name) > 2 || !metadata.isCharacterDevice() ||
            !(target === '/dev/null' || target === '/dev/tty' || /^\/dev\/pts\/[0-9]+$/.test(target))) refused();
      }
    }
  } finally { await directory.close(); }
}

// The successor transactions are fixed before G1: a key holder cannot later
// introduce a transaction, reorder the plan or start a fourth epoch.
function plan(value) {
  if (!Array.isArray(value) || value.length < 1 || value.length > LINUX_SUCCESSOR_PEER_LIMITS.trials) refused();
  const transactions = value.map((item, index) => {
    const tx = exact(item, ['serviceGeneration', 'operation', 'transactionId', 'transactionNonce']);
    if (tx.serviceGeneration !== index + 2 || typeof tx.transactionId !== 'string' ||
        !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(tx.transactionId) ||
        typeof tx.transactionNonce !== 'string' || !/^[0-9a-f]{32}$/.test(tx.transactionNonce)) refused();
    return Object.freeze(tx);
  });
  // Any prefix of update, rollback, uninstall, or a direct uninstall. Compare
  // each operation strictly: a joined string would accept an array or a comma.
  const direct = transactions.length === 1 && transactions[0].operation === 'uninstall';
  if ((!direct && transactions.some(({ operation }, index) => operation !== PLAN[index])) ||
      new Set(transactions.map(({ transactionId }) => transactionId)).size !== transactions.length ||
      new Set(transactions.map(({ transactionNonce }) => transactionNonce)).size !== transactions.length) refused();
  return Object.freeze(transactions);
}

export async function startLinuxSuccessorPeer(input) {
  try { return await start(input); } catch { refused(); }
}

async function start(input) {
  // Check the OS actor before any listener or runtime effect.
  if (process.platform !== 'linux' || typeof process.getuid !== 'function' ||
      process.getuid() === 0 || process.geteuid() !== process.getuid()) refused();
  const options = exact(input, ['hostId', 'hostToken', 'port', 'ipcPath', 'ipcKey', 'transitionKey', 'observerKey',
    'machineId', 'bootId', 'transactions']);
  const { hostId, hostToken, port, ipcPath } = options;
  const secrets = [options.ipcKey, options.transitionKey, options.observerKey];
  if (typeof hostId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(hostId) ||
      typeof hostToken !== 'string' || !/^[A-Za-z0-9_-]{43,128}$/.test(hostToken) ||
      typeof ipcPath !== 'string' || !ipcPath.startsWith('/') || /[\x00-\x1f\x7f]/.test(ipcPath) ||
      ipcPath.split('/').some((part) => part === '.' || part === '..') ||
      Buffer.byteLength(ipcPath) > 100 || !Number.isInteger(port) || port < 0 || port > 65535 ||
      secrets.some((key) => !Buffer.isBuffer(key) || key.length !== 32)) refused();
  // Three independent credentials, none of them the daemon's HOST_TOKEN.
  if (new Set(secrets.map((key) => key.toString('hex'))).size !== secrets.length ||
      secrets.some((key) => key.toString('base64url') === hostToken || key.toString('hex') === hostToken)) refused();
  const machineId = (await readFile('/etc/machine-id', 'utf8')).trim();
  const bootId = (await readFile('/proc/sys/kernel/random/boot_id', 'utf8')).trim();
  if (!/^[0-9a-f]{32}$/.test(machineId) || options.machineId !== machineId || options.bootId !== bootId) refused();
  const transactions = plan(options.transactions);
  const g1 = createLinuxInstallPeerAuthenticator(options.ipcKey);
  const channels = { __proto__: null, transition: authenticator('transition', options.transitionKey),
    observer: authenticator('observer', options.observerKey) };
  const scope = Object.freeze({ guest: LINUX_SUCCESSOR_GUEST, machineId, bootId,
    serviceKey: serviceKeyForTarget({ component: 'daemon', hostId }), registryInvocation: randomBytes(32).toString('hex') });
  const scopeDigest = digest(scope);
  const parentPath = ipcPath.slice(0, ipcPath.lastIndexOf('/')) || '/';
  const parent = await lstat(parentPath, { bigint: true });
  if (!parent.isDirectory() || parent.uid !== BigInt(process.getuid()) || (parent.mode & 0o777n) !== 0o700n) refused();
  const parentHandle = await open(parentPath, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  let ipcIdentity = null;
  let registry = null;
  let server = null;
  let closing = false;
  let poisoned = false;
  let processing = false;
  let requestCount = 0;
  const challenges = new Set();
  const controlSockets = new Set();
  // empty → armed (registered, pong) → stop-expected → closed → armed ...
  let phase = 'empty';
  let trial = 0;
  let operationId = null;
  let armedAt = 0n;
  let attempt = null;
  let record = null;
  let stopAt = 0n;
  let stopCommitment = null;
  let closedAt = 0n;
  let retirement = null;

  async function capture(socket) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), LINUX_INSTALL_WITNESS_LIMITS.readMs);
    try {
      return await readLinuxInstallSocketEvidence({ pid: process.pid, expectedUid: process.getuid(), socket,
        signal: controller.signal });
    } finally { clearTimeout(timer); }
  }
  async function checkIpc() {
    const currentParent = await lstat(parentPath, { bigint: true });
    const heldParent = await parentHandle.stat({ bigint: true });
    if (identity(parent) !== identity(currentParent) || identity(parent) !== identity(heldParent) ||
        currentParent.uid !== parent.uid || (currentParent.mode & 0o777n) !== 0o700n) refused();
    if (ipcIdentity !== null) {
      const current = await lstat(ipcPath, { bigint: true });
      if (!current.isSocket() || identity(current) !== ipcIdentity ||
          current.uid !== BigInt(process.getuid()) || (current.mode & 0o777n) !== 0o600n) refused();
    }
  }
  function currentSocket() {
    if (record === null) return null;
    const socket = record.socket;
    const transport = socket._socket;
    if (socket.readyState !== 1 || !transport || transport.destroyed || registry.connections.get(hostId) !== socket ||
        transport.localAddress !== '127.0.0.1' || transport.remoteAddress !== '127.0.0.1') refused();
    return { localAddress: transport.localAddress, localPort: transport.localPort,
      remoteAddress: transport.remoteAddress, remotePort: transport.remotePort };
  }
  const usable = (expected) => !poisoned && !closing && phase === 'armed' && trial === expected;
  // The 60 second startup window is never extended, also not by a later epoch.
  async function snapshot(expected) {
    await checkIpc();
    if (!usable(expected) || now() - armedAt >= WINDOW_NS) refused();
    const original = record;
    const peer = await capture(currentSocket());
    if (!usable(expected) || record !== original || (original !== null && currentSocket() === null)) refused();
    await checkIpc();
    if (original !== null) {
      let previous = armedAt;
      let missing = false;
      for (const name of EVENTS) {
        const value = original[name];
        if (value === null) { missing = true; continue; }
        if (missing || BigInt(value) <= previous) refused();
        previous = BigInt(value);
      }
    }
    return { armedAtNs: String(armedAt), snapshotAtNs: String(now()),
      state: original === null ? 'armed' : original.pongAtNs === null ? 'registered' : 'pong',
      socketGeneration: original === null ? null : expected,
      events: original === null ? null : Object.fromEntries(EVENTS.map((name) => [name, original[name]])), peer };
  }
  function begin(next) {
    if (poisoned || registry.connections.size !== 0 || registry.wss.clients.size !== 0) refused();
    trial = next;
    phase = 'armed';
    attempt = null;
    record = null;
    stopCommitment = null;
    retirement = null;
    armedAt = now();
  }
  // Both deadlines are judged against this registry's clock at every event
  // that could advance the state, not by a timer that a busy process may
  // delay. Registration and the application PONG belong to the startup
  // window: an epoch that has not answered by then has failed, not merely
  // expired. An announced stop without a normal close in time has failed,
  // even if that close arrives later.
  function settle() {
    const current = now();
    if ((phase === 'armed' && (record === null || record.pongAtNs === null) && current - armedAt >= WINDOW_NS) ||
        (phase === 'stop-expected' && current - stopAt > LINUX_SUCCESSOR_PEER_LIMITS.stopNs)) poisoned = true;
  }
  const sameTransaction = (value, index) => index >= 0 && index < transactions.length &&
    digest(value) === digest(transactions[index]);

  async function successor(channel, body) {
    if (digest(body?.scope) !== scopeDigest || body.schemaVersion !== 1) refused();
    if (channel === 'observer') {
      const f = exact(body, ['schemaVersion', 'operation', 'scope', 'trial', 'transaction', 'stopCommitment',
        'dispatchAtNs', 'exitedAtNs', 'quietUntilNs', 'maxSampleGapNs', 'forced', 'evidenceSha256', 'challenge']);
      // Only this trial's observed normal close can be retired, exactly once.
      if (poisoned || f.operation !== 'retired' || phase !== 'closed' || retirement !== null || f.trial !== trial ||
          !sameTransaction(f.transaction, trial - 1) || f.stopCommitment !== stopCommitment ||
          typeof f.forced !== 'boolean' || typeof f.evidenceSha256 !== 'string' || !HEX.test(f.evidenceSha256)) refused();
      const [dispatch, exited, quiet, gap] = [f.dispatchAtNs, f.exitedAtNs, f.quietUntilNs, f.maxSampleGapNs].map(tick);
      const { stopNs, quietNs, sampleGapNs } = LINUX_SUCCESSOR_PEER_LIMITS;
      // The stop commitment already names THIS stop. A forced exit or a
      // sampling gap reported for it cannot be withdrawn by a second, more
      // favourable acknowledgement, whatever ticks accompany the report.
      if (f.forced || gap > sampleGapNs) {
        poisoned = true;
        refused();
      }
      // The dispatch lies between the announcement and the close this
      // registry saw. Outside that range the duration below has no meaning.
      if (dispatch < stopAt || dispatch > closedAt || exited < dispatch) refused();
      if (exited - dispatch > stopNs) {
        poisoned = true;
        refused();
      }
      // Merely too early. The observer may acknowledge again later.
      const current = now();
      if (quiet - exited < quietNs || quiet > current || current - closedAt < quietNs) refused();
      retirement = digest({ statement: f, closedAtNs: String(closedAt) });
      return { retirementCommitment: retirement, closedAtNs: String(closedAt) };
    }
    if (body.operation === 'arm') {
      const f = exact(body, ['schemaVersion', 'operation', 'scope', 'trial', 'transaction', 'retirementCommitment', 'challenge']);
      // The transaction that stopped the previous epoch starts the next one.
      if (phase !== 'closed' || retirement === null || f.retirementCommitment !== retirement ||
          trial >= LINUX_SUCCESSOR_PEER_LIMITS.trials || f.trial !== trial + 1 ||
          !sameTransaction(f.transaction, trial - 1) || transactions[trial - 1].operation === 'uninstall') refused();
      begin(trial + 1);
      return { armedAtNs: String(armedAt) };
    }
    if (body.operation === 'observe') {
      const f = exact(body, ['schemaVersion', 'operation', 'scope', 'trial', 'transaction', 'challenge']);
      if (trial < 2 || f.trial !== trial || !sameTransaction(f.transaction, trial - 2)) refused();
      return { ...await snapshot(trial), trial };
    }
    if (body.operation === 'identify') {
      // A stop is announced long after the startup window, when no observe can
      // return the registry-side socket identity any more, and the
      // first-install operation ID never leaves its installer. This read-only
      // request returns only that identity for the accepted connection of the
      // current epoch. It carries no startup evidence and extends no window.
      const f = exact(body, ['schemaVersion', 'operation', 'scope', 'trial', 'challenge']);
      if (!usable(f.trial) || record === null || record.pongAtNs === null) refused();
      const original = record;
      const { socket } = await capture(currentSocket());
      // currentSocket() again: a connection that began closing during the
      // capture is not identified, as in the startup snapshot.
      if (!usable(f.trial) || record !== original || socket === null || currentSocket() === null) refused();
      return { trial, socketGeneration: trial, socket };
    }
    const f = exact(body, ['schemaVersion', 'operation', 'scope', 'trial', 'transaction', 'socket', 'ordinal', 'challenge']);
    if (f.operation !== 'stop-expect' || !usable(f.trial) || record === null || record.pongAtNs === null ||
        !sameTransaction(f.transaction, trial - 1) || !Number.isSafeInteger(f.ordinal) || f.ordinal < 1) refused();
    const original = record;
    const live = (await capture(currentSocket())).socket;
    if (!usable(f.trial) || record !== original || digest(f.socket) !== digest(live)) refused();
    // This names the original connection and the stopping transaction. It is
    // not a retirement: only the observer's later acknowledgement opens an arm.
    phase = 'stop-expected';
    stopAt = now();
    stopCommitment = digest({ scope, trial, transaction: transactions[trial - 1], socket: live, ordinal: f.ordinal,
      challenge: f.challenge });
    return { stopExpectedAtNs: String(stopAt), stopCommitment };
  }

  async function handle(wire) {
    settle();
    const envelope = JSON.parse(wire.toString('utf8'));
    if (!canonicalJsonBytes(envelope).equals(wire)) refused();
    if (envelope === null || typeof envelope !== 'object' || !Object.hasOwn(envelope, 'channel')) {
      // Unchanged first-install contract, for the first epoch only.
      const request = g1.verifyRequest(envelope);
      if (challenges.has(request.challenge)) refused();
      challenges.add(request.challenge);
      if (request.operation === 'arm') {
        if (phase !== 'empty' || trial !== 0) refused();
        operationId = request.operationId;
        begin(1);
      } else if (request.operationId !== operationId) refused();
      const evidence = { schemaVersion: 1, operationId, ...await snapshot(1) };
      return g1.response({ ...request, ok: true, evidence });
    }
    const { channel, body, mac } = exact(envelope, ['channel', 'body', 'mac']);
    const auth = typeof channel === 'string' ? channels[channel] : undefined;
    if (!auth || !auth.check('request', body, mac) || typeof body.challenge !== 'string' || !HEX.test(body.challenge) ||
        challenges.has(body.challenge)) refused();
    challenges.add(body.challenge);
    return auth.seal('response', { ...body, ok: true, result: await successor(channel, body) });
  }

  async function close() {
    if (closing) return;
    closing = true;
    for (const socket of controlSockets) socket.destroy();
    const failures = [];
    if (server !== null) {
      try { await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve())); }
      catch (error) { failures.push(error); }
    }
    if (registry !== null) {
      try { await registry.close(); } catch (error) { failures.push(error); }
    }
    // Never unlink an unknown replacement socket or any store/runtime path.
    if (ipcIdentity !== null) {
      try {
        if (identity(await lstat(ipcPath, { bigint: true })) !== ipcIdentity) refused();
        await unlink(ipcPath);
      } catch (error) { if (error?.code !== 'ENOENT') failures.push(error); }
    }
    try { await parentHandle.close(); } catch (error) { failures.push(error); }
    if (failures.length > 0) refused();
  }

  try {
    await checkInheritedHandles();
    const peerIdentity = await capture(null);
    registry = new HostRegistry({ port, tokensByHostId: new Map([[hostId, hostToken]]), loopbackOnly: true,
      workspaceServingEnabled: false, heartbeatIntervalMs: 250, heartbeatTimeoutMs: 2000,
      onError: () => { poisoned = true; } });
    // Observe the real HostRegistry. Never synthesize REGISTER_OK, PING or PONG.
    registry.wss.prependListener('connection', (socket) => {
      // One connection per armed epoch. Anything else is permanent failure.
      if (poisoned || phase !== 'armed' || attempt !== null || now() - armedAt >= WINDOW_NS) {
        poisoned = true;
        socket.terminate();
        return;
      }
      const entry = { socket, receivedRegisterAtNs: null, registeredAtNs: null, registerOkAtNs: null,
        pingAtNs: null, pingConfirmed: false, pongAtNs: null };
      attempt = entry;
      const live = () => attempt === entry && phase === 'armed';
      const originalSend = socket.send;
      socket.send = function send(data, sendOptions, callback) {
        let type = null;
        try {
          const bytes = typeof data === 'string' ? Buffer.from(data) : Buffer.isBuffer(data) ? data : null;
          if (bytes !== null && bytes.length <= 16 * 1024) type = JSON.parse(bytes.toString('utf8'))?.type;
        } catch { /* No frame bytes or parser errors escape this private owner. */ }
        const register = type === 'register_ok';
        if (register) {
          if (!live() || record !== null || entry.receivedRegisterAtNs === null ||
              registry.connections.get(hostId) !== socket) poisoned = true;
          else {
            record = entry;
            entry.registeredAtNs = entry.receivedRegisterAtNs;
          }
        }
        const firstPing = type === 'ping' && live() && record === entry && entry.registerOkAtNs !== null &&
          entry.pingAtNs === null;
        if (firstPing) entry.pingAtNs = String(now());
        const done = typeof sendOptions === 'function' ? sendOptions : callback;
        // A late callback of a retired epoch changes neither state nor a later epoch.
        const wrapped = (error) => {
          if (live()) {
            if (error) poisoned = true;
            else if (register) entry.registerOkAtNs = String(now());
            else if (firstPing) entry.pingConfirmed = true;
          }
          if (typeof done === 'function') done(error);
        };
        return typeof sendOptions === 'object' && sendOptions !== null
          ? originalSend.call(this, data, sendOptions, wrapped) : originalSend.call(this, data, wrapped);
      };
      socket.on('message', (raw, binary) => {
        if (attempt !== entry) return;
        if (binary || raw.length > 16 * 1024) { poisoned = true; socket.terminate(); return; }
        let message;
        try { message = JSON.parse(raw.toString()); } catch { poisoned = true; return; }
        if (message?.type === 'register') {
          if (entry.receivedRegisterAtNs !== null) poisoned = true;
          else entry.receivedRegisterAtNs = String(now());
        } else if (message?.type === 'pong') {
          // A PONG after the startup window is a failed epoch, not a late success.
          settle();
          if (!poisoned && live() && record === entry && registry.connections.get(hostId) === socket &&
              entry.registerOkAtNs !== null && entry.pingAtNs !== null && entry.pingConfirmed &&
              entry.pongAtNs === null && Object.keys(message).length === 1) entry.pongAtNs = String(now());
        }
      });
      socket.on('close', (code) => {
        // Only the announced stop of the accepted connection, closed normally
        // and in time, is not a failure. A killed daemon has no close frame.
        settle();
        if (poisoned || attempt !== entry || record !== entry || phase !== 'stop-expected' || code !== 1000) {
          poisoned = true;
          return;
        }
        closedAt = now();
        phase = 'closed';
      });
      socket.on('error', () => { if (attempt === entry) poisoned = true; });
    });
    await new Promise((resolve, reject) => {
      if (registry.listening) return resolve();
      registry.wss.once('listening', resolve);
      registry.wss.once('error', reject);
    });
    server = createServer((socket) => {
      if (controlSockets.size >= 4 || closing) { socket.destroy(); return; }
      controlSockets.add(socket);
      socket.setTimeout(LINUX_INSTALL_WITNESS_LIMITS.readMs, () => socket.destroy());
      socket.on('error', () => {});
      socket.on('close', () => controlSockets.delete(socket));
      let bytes = Buffer.alloc(0);
      let received = false;
      socket.on('data', async (chunk) => {
        if (received || bytes.length + chunk.length > LINUX_INSTALL_WITNESS_LIMITS.wireBytes) { socket.destroy(); return; }
        bytes = Buffer.concat([bytes, chunk]);
        const newline = bytes.indexOf(10);
        if (newline < 0) return;
        received = true;
        let owns = false;
        try {
          if (newline !== bytes.length - 1 || processing ||
              ++requestCount > LINUX_INSTALL_WITNESS_LIMITS.requests * LINUX_SUCCESSOR_PEER_LIMITS.trials) refused();
          processing = true;
          owns = true;
          const response = await handle(bytes.subarray(0, newline));
          socket.end(Buffer.concat([canonicalJsonBytes(response), Buffer.from('\n')]));
        } catch {
          // A refusal never becomes a success-shaped response and returns
          // no request, credential, frame or exception text.
          socket.destroy();
        } finally { if (owns) processing = false; }
      });
    });
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(ipcPath, resolve);
    });
    await chmod(ipcPath, 0o600);
    const ipc = await lstat(ipcPath, { bigint: true });
    if (!ipc.isSocket() || ipc.uid !== BigInt(process.getuid()) || (ipc.mode & 0o777n) !== 0o600n) refused();
    ipcIdentity = identity(ipc);
    await checkIpc();
    const address = registry.wss.address();
    if (!address || typeof address === 'string' || address.address !== '127.0.0.1') refused();
    return Object.freeze({ peerIdentity, address: Object.freeze({ address: address.address, port: address.port }),
      ipcPath, scope, close });
  } catch {
    try { await close(); } catch { /* Report only the bounded fixture refusal. */ }
    refused();
  }
}
