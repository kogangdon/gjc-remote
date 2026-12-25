import { closeSync, fstatSync, readFileSync, readlinkSync } from 'node:fs';
import {
  LINUX_SUCCESSOR_ACTIVATED_PATHS, startLinuxSuccessorPeerActivated,
} from '../native-control/test-fixtures/service-linux-successor-peer.mjs';
import { assertPinnedRuntime, parseLinuxSuccessorPlan } from './linux-successor-entrypoint.mjs';

const ENTRYPOINT = '/opt/gjc-successor/management/scripts/start-linux-successor-registry.mjs';
const HOST_ID = 'gjc-first-install-daemon';
const PORT = 13791;
const HEX = /^[0-9a-f]{64}$/;
const CREDENTIALS = ['daemon', 'ipc', 'transition', 'observer', 'plan'];

function refuse() {
  throw new Error('LINUX_SUCCESSOR_REGISTRY_REFUSED');
}

function checkActorAndActivation() {
  assertPinnedRuntime({ entrypoint: ENTRYPOINT, url: import.meta.url, uid: 999, gid: 989, groups: [989] });
  if (process.env.LISTEN_PID !== String(process.pid) || process.env.LISTEN_FDS !== '1' ||
      process.env.LISTEN_FDNAMES !== 'observer' || typeof process.env.GJC_HANDOFF_ID !== 'string') refuse();
}

function readCredentials() {
  // The reviewed launcher verified the exact systemd ACLs and sealed this
  // anonymous file. No second lookup through the mutable credential pathname.
  const descriptor = 4;
  checkActorAndActivation();
  const before = fstatSync(descriptor, { bigint: true });
  if (`${before.dev}:${before.ino}` !== process.env.GJC_HANDOFF_ID ||
      readlinkSync('/proc/self/fd/4') !== '/memfd:gjc-registry (deleted)') refuse();
  let bytes;
  try {
    const flags = /^flags:\s+([0-7]+)$/m.exec(readFileSync('/proc/self/fdinfo/4', 'ascii'));
    if (!flags || (BigInt(`0o${flags[1]}`) & 3n) !== 0n || before.uid !== 999n ||
        before.mode !== 0o100400n || before.nlink !== 0n || before.size > 69748n) refuse();
    bytes = readFileSync(descriptor);
    if (BigInt(bytes.length) !== before.size) refuse();
    const credentials = {};
    let offset = 0;
    for (const name of CREDENTIALS) {
      const length = bytes.readUInt32BE(offset);
      offset += 4;
      const maximum = name === 'plan' ? 65536 : name === 'daemon' ? 4096 : 32;
      if (length < 1 || length > maximum || offset + length > bytes.length) refuse();
      credentials[name] = Buffer.from(bytes.subarray(offset, offset + length));
      offset += length;
    }
    if (offset !== bytes.length) refuse();
    return credentials;
  } finally {
    bytes?.fill(0);
    closeSync(descriptor);
  }
}

function parseDaemon(bytes) {
  if (bytes.length === 0 || bytes.length > 4096 || bytes.at(-1) !== 10 ||
      bytes.some((byte) => byte !== 10 && (byte < 0x20 || byte > 0x7e))) refuse();
  const fields = new Map();
  const lines = bytes.toString('latin1').slice(0, -1).split('\n');
  for (const line of lines) {
    const separator = line.indexOf('=');
    if (separator < 1) refuse();
    const name = line.slice(0, separator);
    if (fields.has(name)) refuse();
    fields.set(name, line.slice(separator + 1));
  }
  if (fields.size !== 5 || fields.get('HOST_ID') !== HOST_ID || fields.get('BOT_WS_URL') !== `ws://127.0.0.1:${PORT}` ||
      !/^[A-Za-z0-9._-]{1,48}$/.test(fields.get('HOST_LABEL') ?? '') || !HEX.test(fields.get('HOST_TOKEN') ?? '') ||
      fields.get('GJC_SHUTDOWN_TIMEOUT_MS') !== '15000') refuse();
  return fields.get('HOST_TOKEN');
}

async function run() {
  const credentials = readCredentials();
  const hostToken = parseDaemon(credentials.daemon);
  const plan = parseLinuxSuccessorPlan(credentials.plan);
  if (credentials.ipc.length !== 32 || credentials.transition.length !== 32 || credentials.observer.length !== 32 ||
      new Set([credentials.ipc, credentials.transition, credentials.observer].map((key) => key.toString('hex'))).size !== 3 ||
      credentials.ipc.toString('hex') === hostToken || credentials.transition.toString('hex') === hostToken ||
      credentials.observer.toString('hex') === hostToken) refuse();
  const peer = await startLinuxSuccessorPeerActivated({
    hostId: HOST_ID,
    hostToken,
    port: PORT,
    ipcPath: LINUX_SUCCESSOR_ACTIVATED_PATHS.ipc,
    ipcKey: credentials.ipc,
    transitionKey: credentials.transition,
    observerKey: credentials.observer,
    machineId: plan.machineId,
    bootId: plan.bootId,
    transactions: plan.transactions,
    scopeFingerprint: plan.scopeFingerprint,
  });
  credentials.daemon.fill(0);
  credentials.ipc.fill(0);
  credentials.transition.fill(0);
  credentials.observer.fill(0);
  credentials.plan.fill(0);
  process.stdout.write(`gjc-successor-registry-ready:${plan.scopeFingerprint}\n`);
  let stopping = false;
  const shutdown = async () => {
    if (stopping) return;
    stopping = true;
    try {
      await peer.close();
      process.exitCode = 0;
    } catch {
      process.exitCode = 1;
    }
  };
  process.once('SIGTERM', shutdown);
  process.once('SIGINT', shutdown);
}

try {
  await run();
} catch {
  process.stderr.write('LINUX_SUCCESSOR_REGISTRY_REFUSED\n');
  process.exitCode = 1;
}
