import { createHash } from 'node:crypto';
import {
  constants as fsConstants, accessSync, closeSync, fstatSync, lstatSync, openSync, readFileSync, realpathSync,
} from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parseCanonicalJsonBytes } from '../shared/strict-json.js';
import {
  LINUX_SUCCESSOR_ACTIVATED_PATHS, LINUX_SUCCESSOR_ACTIVATED_SCOPE_FINGERPRINT, startLinuxSuccessorPeerActivated,
} from '../native-control/test-fixtures/service-linux-successor-peer.mjs';

const NODE = '/opt/gjc-first-install/g003-first-install-v1/controller/runtime/bin/node';
const NODE_SHA256 = 'e9808148eec2028d0274b28cd495aa871c8d0b4982a1f600187664e903f98d0f';
const ENTRYPOINT = '/opt/gjc-successor/management/scripts/start-linux-successor-registry.mjs';
const SCOPE_FINGERPRINT = LINUX_SUCCESSOR_ACTIVATED_SCOPE_FINGERPRINT;
const HOST_ID = 'gjc-first-install-daemon';
const PORT = 13791;
const MACHINE = /^[0-9a-f]{32}$/;
const BOOT = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const HEX = /^[0-9a-f]{64}$/;
const CREDENTIALS = ['daemon', 'ipc', 'transition', 'observer', 'plan'];

function refuse() {
  throw new Error('LINUX_SUCCESSOR_REGISTRY_REFUSED');
}

function exact(value, keys) {
  if (value === null || typeof value !== 'object' || Array.isArray(value) ||
      Object.getPrototypeOf(value) !== Object.prototype || Reflect.ownKeys(value).length !== keys.length) refuse();
  const result = {};
  for (const key of keys) {
    const field = Object.getOwnPropertyDescriptor(value, key);
    if (!field?.enumerable || !Object.hasOwn(field, 'value')) refuse();
    result[key] = field.value;
  }
  return result;
}

function protectedPath(path, directory = false) {
  if (!path.startsWith('/') || realpathSync(path) !== path) refuse();
  let current = '/';
  const parts = path.split('/').filter(Boolean);
  for (let index = 0; index < parts.length; index += 1) {
    current = `${current === '/' ? '' : current}/${parts[index]}`;
    const entry = lstatSync(current, { bigint: true });
    const final = index === parts.length - 1;
    if (entry.isSymbolicLink() || entry.uid !== 0n || (entry.mode & 0o7022n) !== 0n) refuse();
    if (final && directory) {
      if (!entry.isDirectory()) refuse();
    } else if (final && (!entry.isFile() || entry.nlink !== 1n)) refuse();
    else if (!final && !entry.isDirectory()) refuse();
  }
  return lstatSync(path, { bigint: true });
}

function credentialDirectory(path) {
  if (!path.startsWith('/run/credentials/') || realpathSync(path) !== path) refuse();
  let current = '/';
  const parts = path.split('/').filter(Boolean);
  for (let index = 0; index < parts.length; index += 1) {
    current = `${current === '/' ? '' : current}/${parts[index]}`;
    const entry = lstatSync(current, { bigint: true });
    const final = index === parts.length - 1;
    if (entry.isSymbolicLink() || (entry.mode & 0o22n) !== 0n) refuse();
    if (final) {
      if (!entry.isDirectory() || (entry.uid !== 0n && entry.uid !== 999n)) refuse();
    } else if (!entry.isDirectory() || entry.uid !== 0n) refuse();
  }
  accessSync(path, fsConstants.R_OK | fsConstants.X_OK);
}

function checkActorAndActivation() {
  if (process.platform !== 'linux' || process.arch !== 'x64' || process.execPath !== NODE ||
      process.argv.length !== 2 || process.argv[1] !== ENTRYPOINT ||
      typeof process.getuid !== 'function' || process.getuid() !== 999 || process.geteuid() !== 999 ||
      process.getgid() !== 989 || process.getegid() !== 989 || process.getgroups().some((gid) => gid !== 989) ||
      process.env.LISTEN_PID !== String(process.pid) || process.env.LISTEN_FDS !== '1' ||
      process.env.LISTEN_FDNAMES !== 'observer' || typeof process.env.CREDENTIALS_DIRECTORY !== 'string' ||
      Object.hasOwn(process.env, 'NODE_OPTIONS') || Object.hasOwn(process.env, 'NODE_PATH') ||
      Object.hasOwn(process.env, 'NODE_V8_COVERAGE') || Object.hasOwn(process.env, 'NODE_DEBUG')) refuse();
  const entrypoint = fileURLToPath(import.meta.url);
  if (entrypoint !== ENTRYPOINT) refuse();
  protectedPath(NODE);
  protectedPath(ENTRYPOINT);
  const actualNodeHash = createHash('sha256').update(readFileSync(NODE)).digest('hex');
  if (actualNodeHash !== NODE_SHA256) refuse();
  credentialDirectory(process.env.CREDENTIALS_DIRECTORY);
}

function readCredential(name, maxBytes) {
  const directory = process.env.CREDENTIALS_DIRECTORY;
  const path = `${directory}/${name}`;
  const descriptor = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_CLOEXEC);
  try {
    const before = fstatSync(descriptor, { bigint: true });
    const named = lstatSync(path, { bigint: true });
    if (!before.isFile() || before.nlink !== 1n || before.size < 1n || before.size > BigInt(maxBytes) ||
        before.dev !== named.dev || before.ino !== named.ino || before.uid !== named.uid || before.gid !== named.gid ||
        !named.isFile() || named.nlink !== 1n || (named.mode & 0o077n) !== 0n) refuse();
    const bytes = readFileSync(descriptor);
    const after = fstatSync(descriptor, { bigint: true });
    const current = lstatSync(path, { bigint: true });
    if (BigInt(bytes.length) !== before.size || before.dev !== after.dev || before.ino !== after.ino ||
        before.size !== after.size || before.mtimeNs !== after.mtimeNs || before.ctimeNs !== after.ctimeNs ||
        before.dev !== current.dev || before.ino !== current.ino) refuse();
    return bytes;
  } finally { closeSync(descriptor); }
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

function parsePlan(bytes) {
  let parsed;
  try { parsed = parseCanonicalJsonBytes(bytes, { maxBytes: 64 * 1024, maxDepth: 8, maxNodes: 256 }); }
  catch { refuse(); }
  const plan = exact(parsed, ['machineId', 'bootId', 'transactions', 'scopeFingerprint']);
  if (!MACHINE.test(plan.machineId) || !BOOT.test(plan.bootId) || plan.scopeFingerprint !== SCOPE_FINGERPRINT ||
      !Array.isArray(plan.transactions)) refuse();
  const expected = new Map([
    ['gjc-240-b-s1a-01', ['update', 'rollback', 'uninstall']],
    ['gjc-240-b-s1b-01', ['update']],
    ['gjc-240-b-s2-01', ['uninstall']],
  ]).get(readFileSync('/proc/sys/kernel/hostname', 'ascii').trim());
  if (!expected || expected.length !== plan.transactions.length ||
      expected.some((operation, index) => plan.transactions[index].operation !== operation)) refuse();
  return plan;
}

async function run() {
  checkActorAndActivation();
  const credentials = Object.fromEntries(CREDENTIALS.map((name) => [name, readCredential(name, name === 'plan' ? 64 * 1024 : 4096)]));
  const hostToken = parseDaemon(credentials.daemon);
  const plan = parsePlan(credentials.plan);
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
