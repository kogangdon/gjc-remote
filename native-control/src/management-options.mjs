// Fixed inputs of one reviewed Linux successor management copy. Only the slot
// that prepare-linux-successor-management.mjs writes into such a copy calls this;
// the stock slot stays null. Reading here consumes no authority and starts no
// process. All paths are root-owned and fixed; nothing is taken from the caller.
//
// /etc/gjc-successor: plan.json, scope.json, transition.key, session.json (the
//   `session` output of collect-linux-successor-snapshot.mjs), g1.json (copied
//   from the observer's sealed output) and delegations/<sha256>.json
// /var/lib/gjc-successor/controller (0700): journal.json, the document and its
//   pins in one file, first made from the sealed output, then replaced by each
//   transaction; checkpoint.json, written by an update that stops at R1 or R2
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { closeSync, constants, fsyncSync, openSync, readFileSync, renameSync, writeSync } from 'node:fs';
import { createRequire } from 'node:module';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { canonicalJsonBytes, parseCanonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { check, LINUX_SUCCESSOR_NODE, parseLinuxSuccessorPlan, protectedFile } from '../../scripts/linux-successor-entrypoint.mjs';
import { createLinuxSuccessorPeerClient, LINUX_SUCCESSOR_ACTIVATED_PATHS } from '../test-fixtures/service-linux-successor-peer.mjs';
import { FIRST_INSTALL_KEY } from './service-linux-first-install-scope.js';
import { createLinuxFirstInstallWitnessTransport } from './service-linux-install-observation.js';
import { createLinuxSuccessorInvoke, LINUX_SUCCESSOR_UNIT } from './service-linux-successor-command.js';
import { composeLinuxSuccessorHostOptions } from './service-linux-successor-composition.js';
import {
  inspectLinuxSuccessorDelegationAuthorityInternal, readLinuxSuccessorProtectedFileInternal,
} from './service-linux-successor-delegation.js';
import { createLinuxSuccessorObserverLink } from './service-linux-successor-observer-link.js';
import { openLinuxSuccessorSession } from './service-linux-successor-session.js';
import { inspectLinuxSuccessorSource } from './service-linux-successor-source.js';
import { assertSuccessorNativeExports } from './service-successor-native-provenance.js';

const INPUTS = '/etc/gjc-successor';
const STATE = '/var/lib/gjc-successor/controller';
const CREDENTIAL = '/run/gjc-successor/observer-ipc/credential.json';
const ADDON = fileURLToPath(new URL('../build/Release/native_successor_controller.node', import.meta.url));
const IPC = fileURLToPath(new URL('../../scripts/linux-successor-observer-ipc.py', import.meta.url));
const ENTRYPOINT = fileURLToPath(new URL('./service-entrypoint.js', import.meta.url));
const ROLES = Object.freeze({ management: 1000, bot: 999, recovery: 995, daemon: 997, system: 0 });
const ENVIRONMENT = Object.freeze({ PATH: '/usr/bin:/bin', HOME: '/nonexistent', LANG: 'C', LC_ALL: 'C', TZ: 'UTC' });
const LIMITS = Object.freeze({ maxBytes: 48 << 20, maxDepth: 48, maxNodes: 500_000 });
const CURSOR = /^-- cursor: ([A-Za-z0-9_.:,;+/=-]{1,2048})\n$/;

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const parse = (bytes) => parseCanonicalJsonBytes(bytes, LIMITS);

function read(path) {
  protectedFile(path);
  return readFileSync(path);
}

function replace(path, bytes) {
  const temporary = `${path}.next`;
  const fd = openSync(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try {
    for (let at = 0; at < bytes.length;) at += writeSync(fd, bytes, at);
    fsyncSync(fd);
  } finally { closeSync(fd); }
  renameSync(temporary, path);
  const directory = openSync(STATE, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try { fsyncSync(directory); } finally { closeSync(directory); }
}

// The document and its pins are replaced together or not at all.
function readPair(name) {
  const { document, retained, ...facts } = parse(read(`${STATE}/${name}.json`));
  return { ...facts, document: Buffer.from(document, 'base64'), retained: Buffer.from(retained, 'base64') };
}

function savePair(name, { document, retained, ...facts }) {
  replace(`${STATE}/${name}.json`, canonicalJsonBytes({ ...facts, document: document.toString('base64'),
    retained: retained.toString('base64') }, LIMITS));
}

const state = Object.freeze({
  readJournal: () => readPair('journal'),
  saveJournal: (value) => savePair('journal', value),
  readCheckpoint: () => readPair('checkpoint'),
  saveCheckpoint: (value) => savePair('checkpoint', value),
  readDelegation: (digest) => readLinuxSuccessorProtectedFileInternal(`${INPUTS}/delegations/${digest}.json`),
});

function readCursor() {
  const result = spawnSync('/usr/bin/journalctl', ['-u', LINUX_SUCCESSOR_UNIT, '-b', '-n', '0', '--quiet', '--show-cursor'], {
    cwd: '/', env: ENVIRONMENT, stdio: ['ignore', 'pipe', 'pipe'], timeout: 5000, maxBuffer: 16 * 1024 });
  const match = CURSOR.exec(result.stdout?.toString('utf8') ?? '');
  check(result.status === 0 && result.stderr.length === 0 && match !== null);
  return match[1];
}

export function createManagementOptions({ operation, delegation: consumer }) {
  const planBytes = read(`${INPUTS}/plan.json`);
  const plan = parseLinuxSuccessorPlan(planBytes);
  const credential = parse(read(CREDENTIAL));
  const { transaction, controller, planBindingSha256 } = credential;
  check(planBindingSha256 === sha256(planBytes) && credential.bootId === plan.bootId &&
    transaction.operation === (operation === 'recover' ? 'update' : operation));
  const { scope, peerIdentity } = parse(read(`${INPUTS}/scope.json`));
  const g1Bytes = read(`${INPUTS}/g1.json`);
  const { origin, locks } = parse(read(`${INPUTS}/session.json`));
  const environment = Object.freeze({ ...ENVIRONMENT, INVOCATION_ID: controller.invocationId });

  protectedFile(ADDON);
  const native = createRequire(import.meta.url)(ADDON);
  assertSuccessorNativeExports(native);
  const key = read(`${INPUTS}/transition.key`);
  const transitionClient = createLinuxSuccessorPeerClient({ socketPath: LINUX_SUCCESSOR_ACTIVATED_PATHS.ipc,
    channel: 'transition', key, scope });
  key.fill(0);

  // The registry is observed once, by an account-dropped collector, when needed.
  let transport = null;
  const captureProcess = Object.freeze((query) => {
    transport ??= createLinuxFirstInstallWitnessTransport({ peerGid: 989, daemonGid: 988,
      peerProcess: { ...peerIdentity, executableSha256: peerIdentity.image.sha256 } }).open({
      binding: { serviceKey: FIRST_INSTALL_KEY, peerUid: ROLES.bot, roles: { daemon: { value: `uid:${ROLES.daemon}` } } },
      info: { captureTrialEvidence() { check(false); } } });
    return transport.captureSocketEvidence(query);
  });
  const stat = readFileSync('/proc/self/stat', 'latin1');
  const self = { ...controller, pid: process.pid, startTicks: stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19] };

  const hostOptions = composeLinuxSuccessorHostOptions({
    operation, transaction, transactions: plan.transactions, machineId: plan.machineId, bootId: plan.bootId,
    g1: { sha256: sha256(g1Bytes), sampler: parse(g1Bytes).sampler }, self,
    sessionInput: { native, roles: ROLES, origin, locks }, openSession: openLinuxSuccessorSession,
    openLink: (readJournal) => createLinuxSuccessorObserverLink({ readJournal,
      binding: { transactionId: transaction.transactionId, transactionNonce: transaction.transactionNonce, planBindingSha256 },
      helper: spawn('/usr/bin/python3', ['-I', '-S', IPC, 'client'], { cwd: '/', env: environment, stdio: ['pipe', 'pipe', 'inherit'] }) }),
    invoke: createLinuxSuccessorInvoke({ unit: LINUX_SUCCESSOR_UNIT }), transitionClient, peerIdentity, captureProcess,
    inspectSource: inspectLinuxSuccessorSource, readCursor, nowMs: Date.now, wait: delay, state,
    inspectAuthority: (request, authority) => inspectLinuxSuccessorDelegationAuthorityInternal({ consumer, request, authority }),
  });
  return Object.freeze({ hostOptions, invocation: Object.freeze({
    platform: 'linux', architecture: 'x64', argv: Object.freeze([LINUX_SUCCESSOR_NODE, ENTRYPOINT, operation]),
    execArgv: Object.freeze([]), execPath: LINUX_SUCCESSOR_NODE, executableRealPath: LINUX_SUCCESSOR_NODE,
    entrypointRealPath: ENTRYPOINT, cwd: '/', env: environment }) });
}
Object.freeze(createManagementOptions);
