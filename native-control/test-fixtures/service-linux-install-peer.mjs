import { constants } from 'node:fs';
import { chmod, lstat, open, opendir, readlink, stat, unlink } from 'node:fs/promises';
import { createServer } from 'node:net';
import { HostRegistry } from '../../bot/src/host-registry.js';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import {
  createLinuxInstallPeerAuthenticator,
  LINUX_INSTALL_WITNESS_LIMITS,
  readLinuxInstallSocketEvidence,
} from '../src/service-linux-install-witness.js';

// Fixture-owner API only: no CLI, root dispatch, token argv, service/store
// access, provider/session/workspace calls, or supervisor. Its independent
// nonroot caller owns the process and keeps it alive after installer exit.
function refused() {
  const error = new Error('SERVICE_LINUX_INSTALL_PEER_REFUSED');
  error.code = 'SERVICE_LINUX_INSTALL_PEER_REFUSED';
  throw error;
}
function ordinary(value) {
  if (!value || typeof value !== 'object' || Object.getPrototypeOf(value) !== Object.prototype) refused();
  const result = {};
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== 'string') refused();
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) refused();
    Object.defineProperty(result, key, { value: descriptor.value, enumerable: true });
  }
  return result;
}
function tick() { return String(process.hrtime.bigint()); }
function identity(value) { return `${value.dev}:${value.ino}`; }

async function checkInheritedHandles() {
  const directory = await opendir('/proc/self/fd');
  let count = 0;
  try {
    for (;;) {
      const entry = await directory.read();
      if (entry === null) break;
      if (++count > LINUX_INSTALL_WITNESS_LIMITS.descriptors) refused();
      if (!/^(?:0|[1-9][0-9]*)$/.test(entry.name)) refused();
      let target;
      try { target = await readlink(`/proc/self/fd/${entry.name}`); } catch (error) {
        if (error?.code === 'ENOENT') continue;
        throw error;
      }
      if (target.startsWith('socket:[') && Number(entry.name) > 2) refused();
      if (!target.startsWith('/')) continue;
      const info = await open(`/proc/self/fdinfo/${entry.name}`, constants.O_RDONLY | constants.O_NOFOLLOW);
      try {
        const buffer = Buffer.alloc(4097);
        const { bytesRead } = await info.read(buffer, 0, buffer.length, 0);
        if (bytesRead === buffer.length) refused();
        const flags = /^flags:\s+([0-7]+)$/m.exec(buffer.subarray(0, bytesRead).toString('utf8'));
        if (!flags) refused();
        if ((Number.parseInt(flags[1], 8) & 3) !== constants.O_RDONLY) {
          // Even fd 1/2 must not be a writable store/release file. The
          // independent owner may collect output through a pipe or tty/null.
          const metadata = await stat(`/proc/self/fd/${entry.name}`);
          if (Number(entry.name) > 2 || !metadata.isCharacterDevice() ||
              !(target === '/dev/null' || target === '/dev/tty' || /^\/dev\/pts\/[0-9]+$/.test(target))) refused();
        }
      } finally { await info.close(); }
    }
  } finally { await directory.close(); }
}

export async function startLinuxInstallPeer(input) {
  try { return await startPeer(input); } catch { refused(); }
}

async function startPeer(input) {
  // Check the OS actor before any listener or runtime effect.
  if (process.platform !== 'linux' || typeof process.getuid !== 'function' ||
      process.getuid() === 0 || process.geteuid() !== process.getuid()) refused();
  const options = ordinary(input);
  const names = ['hostId', 'hostToken', 'ipcPath', 'ipcKey', 'port'];
  if (Object.keys(options).length !== names.length || !names.every((name) => Object.hasOwn(options, name))) refused();
  const { hostId, hostToken, ipcPath, ipcKey, port } = options;
  if (typeof hostId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(hostId) ||
      typeof hostToken !== 'string' || !/^[A-Za-z0-9_-]{43,128}$/.test(hostToken) ||
      typeof ipcPath !== 'string' || !ipcPath.startsWith('/') || /[\x00-\x1f\x7f]/.test(ipcPath) ||
      ipcPath.split('/').some((part) => part === '.' || part === '..') ||
      Buffer.byteLength(ipcPath) > 100 || !Number.isInteger(port) || port < 0 || port > 65535) refused();
  const auth = createLinuxInstallPeerAuthenticator(ipcKey);
  // Independent credentials; sharing HOST_TOKEN as the observer key is refused.
  if (ipcKey.toString('base64url') === hostToken || ipcKey.toString('hex') === hostToken) refused();
  const parentPath = ipcPath.slice(0, ipcPath.lastIndexOf('/')) || '/';
  const parent = await lstat(parentPath, { bigint: true }).catch(() => refused());
  if (!parent.isDirectory() || parent.uid !== BigInt(process.getuid()) || (parent.mode & 0o777n) !== 0o700n) refused();
  // Keep a no-follow handle to the fixture-owned IPC parent for the lifetime.
  const parentHandle = await open(parentPath, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW).catch(() => refused());
  let ipcIdentity = null;
  let registry = null;
  let server = null;
  let operationId = null;
  let armedAtNs = null;
  let connectionCount = 0;
  let record = null;
  let poisoned = false;
  let closing = false;
  let requestCount = 0;
  let processing = false;
  const challenges = new Set();
  const controlSockets = new Set();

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
    if (poisoned || socket.readyState !== 1 || socket._socket?.destroyed ||
        registry.connections.get(hostId) !== socket) refused();
    const transport = socket._socket;
    if (transport.localAddress !== '127.0.0.1' || transport.remoteAddress !== '127.0.0.1') refused();
    return { localAddress: transport.localAddress, localPort: transport.localPort,
      remoteAddress: transport.remoteAddress, remotePort: transport.remotePort };
  }
  async function snapshot() {
    await checkIpc();
    if (operationId === null || poisoned || closing) refused();
    if (BigInt(tick()) - BigInt(armedAtNs) >= BigInt(LINUX_INSTALL_WITNESS_LIMITS.windowMs) * 1_000_000n) refused();
    const original = record;
    const socket = currentSocket();
    const peer = await capture(socket);
    if (record !== original || poisoned || (original !== null && currentSocket() === null)) refused();
    await checkIpc();
    if (original !== null) {
      let previous = BigInt(armedAtNs);
      let missing = false;
      for (const name of ['registeredAtNs', 'registerOkAtNs', 'pingAtNs', 'pongAtNs']) {
        const value = original[name];
        if (value === null) { missing = true; continue; }
        if (missing || BigInt(value) <= previous) refused();
        previous = BigInt(value);
      }
    }
    return { schemaVersion: 1, operationId, armedAtNs, snapshotAtNs: tick(),
      state: original === null ? 'armed' : original.pongAtNs === null ? 'registered' : 'pong',
      socketGeneration: original === null ? null : 1,
      events: original === null ? null : { registeredAtNs: original.registeredAtNs,
        registerOkAtNs: original.registerOkAtNs, pingAtNs: original.pingAtNs, pongAtNs: original.pongAtNs }, peer };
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
    // Node's Unix server removes its own socket on close. Never unlink an
    // unknown replacement, nor delete the namespace/config/runtime/store.
    if (ipcIdentity !== null) {
      try {
        const current = await lstat(ipcPath, { bigint: true });
        if (identity(current) !== ipcIdentity) refused();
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
    // Observe this fixture's actual HostRegistry. Never synthesize REGISTER_OK,
    // PING or PONG, and never mistake WebSocket control pong for application pong.
    registry.wss.prependListener('connection', (socket) => {
      connectionCount += 1;
      if (operationId === null || connectionCount !== 1 || record !== null) {
        poisoned = true;
        socket.terminate();
        return;
      }
      const entry = { socket, receivedRegisterAtNs: null, registeredAtNs: null, registerOkAtNs: null,
        pingAtNs: null, pingConfirmed: false, pongAtNs: null };
      const originalSend = socket.send;
      socket.send = function send(data, sendOptions, callback) {
        let type = null;
        try {
          const bytes = typeof data === 'string' ? Buffer.from(data) : Buffer.isBuffer(data) ? data : null;
          if (bytes !== null && bytes.length <= 16 * 1024) type = JSON.parse(bytes.toString('utf8'))?.type;
        } catch { /* No frame bytes or parser errors escape this private owner. */ }
        const register = type === 'register_ok';
        const ping = type === 'ping';
        if (register) {
          if (record !== null || entry.receivedRegisterAtNs === null || registry.connections.get(hostId) !== socket) poisoned = true;
          else {
            record = entry;
            entry.registeredAtNs = entry.receivedRegisterAtNs;
          }
        }
        const firstPing = ping && record === entry && entry.registerOkAtNs !== null && entry.pingAtNs === null;
        if (firstPing) entry.pingAtNs = tick();
        const done = typeof sendOptions === 'function' ? sendOptions : callback;
        const wrapped = (error) => {
          if (error) poisoned = true;
          else if (register) entry.registerOkAtNs = tick();
          else if (firstPing) entry.pingConfirmed = true;
          if (typeof done === 'function') done(error);
        };
        return typeof sendOptions === 'object' && sendOptions !== null
          ? originalSend.call(this, data, sendOptions, wrapped) : originalSend.call(this, data, wrapped);
      };
      socket.on('message', (raw, binary) => {
        if (binary || raw.length > 16 * 1024) { poisoned = true; socket.terminate(); return; }
        let message;
        try { message = JSON.parse(raw.toString()); } catch { poisoned = true; return; }
        if (message?.type === 'register') {
          if (entry.receivedRegisterAtNs !== null) poisoned = true;
          else entry.receivedRegisterAtNs = tick();
        } else if (message?.type === 'pong') {
          if (record === entry && registry.connections.get(hostId) === socket && entry.registerOkAtNs !== null &&
              entry.pingAtNs !== null && entry.pingConfirmed && entry.pongAtNs === null &&
              Object.keys(message).length === 1) entry.pongAtNs = tick();
        }
      });
      socket.on('close', () => { poisoned = true; });
      socket.on('error', () => { poisoned = true; });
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
        let ownsProcessing = false;
        try {
          if (newline !== bytes.length - 1 || processing || ++requestCount > LINUX_INSTALL_WITNESS_LIMITS.requests) refused();
          const wire = bytes.subarray(0, newline);
          const envelope = JSON.parse(wire.toString('utf8'));
          if (!canonicalJsonBytes(envelope).equals(wire)) refused();
          const request = auth.verifyRequest(envelope);
          if (challenges.has(request.challenge)) refused();
          challenges.add(request.challenge);
          processing = true;
          ownsProcessing = true;
          if (request.operation === 'arm') {
            if (operationId !== null || connectionCount !== 0 || registry.connections.size !== 0 || registry.wss.clients.size !== 0 || poisoned) refused();
            operationId = request.operationId;
            armedAtNs = tick();
          } else if (request.operationId !== operationId) refused();
          const evidence = await snapshot();
          const response = auth.response({ ...request, ok: true, evidence });
          socket.end(Buffer.concat([canonicalJsonBytes(response), Buffer.from('\n')]));
        } catch {
          // Refusal/unknown evidence never becomes a success-shaped response.
          // No request, token, IPC key, frame, or exception text is returned.
          socket.destroy();
        } finally { if (ownsProcessing) processing = false; }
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
      ipcPath, close });
  } catch {
    try { await close(); } catch { /* Report only the bounded fixture refusal. */ }
    refused();
  }
}
