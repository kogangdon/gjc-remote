// Long-lived observer unit: gjc-successor-observer.service, User/Group 1001 with
// systemd-journal, Slice=system.slice, Restart=no, KillMode=mixed (a stop must
// not kill the commands of a sample being taken), MountFlags=private,
// BindPaths=/var/lib/gjc-successor/observer (empty, 1001, 0700) and
// LoadCredential=observer, plan and scope. `plan` is the registry's own plan;
// `scope` is the record the running registry wrote. The store must be empty, so
// a second start refuses: one observer lives from before G1 to the last stop.
//
// The administrator provides, root-owned with group 1001:
//   /run/gjc-successor/g1/{snapshot,startup-witness}.json, then pins.json last
//   /run/gjc-successor/observer-ipc/credential.json, replaced per controller
// Each file is written under another name in its directory and renamed into place.
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { closeSync, constants, fstatSync, fsyncSync, lstatSync, openSync, readdirSync, readFileSync, writeSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import { canonicalJsonBytes, parseCanonicalJsonBytes } from '../shared/strict-json.js';
import {
  createLinuxSuccessorPeerClient, LINUX_SUCCESSOR_ACTIVATED_PATHS, LINUX_SUCCESSOR_GUEST,
} from '../native-control/test-fixtures/service-linux-successor-peer.mjs';
import { collectLinuxSuccessorAnchor } from './collect-linux-successor-anchor.mjs';
import { assertPinnedRuntime, check, exact, parseLinuxSuccessorPlan, protectedFile } from './linux-successor-entrypoint.mjs';
import { createLinuxSuccessorObserverService } from './linux-successor-observer-service.mjs';
import { createLinuxSuccessorObserverStore } from './linux-successor-observer-store.mjs';
import { createLinuxSuccessorObserver } from './service-linux-successor-observer.mjs';

const ENTRYPOINT = '/opt/gjc-successor/management/scripts/start-linux-successor-observer.mjs';
const IPC = '/opt/gjc-successor/management/scripts/linux-successor-observer-ipc.py';
const UNIT = 'gjc-successor-observer.service';
const CREDENTIALS = `/run/credentials/${UNIT}`;
const STORE = '/var/lib/gjc-successor/observer';
const SEALED = '/run/gjc-successor/sealed';
const G1 = '/run/gjc-successor/g1';
const SESSION = '/run/gjc-successor/observer-ipc/credential.json';
const UID = 1001;
const POLL_MS = 100;
const CHUNK = 45 * 1024;
const STREAMED = new Set(['sampleFence', 'readChain']);
const FRAME = { maxBytes: 64 * 1024, maxDepth: 48, maxNodes: 500_000 };
const CHAIN = { maxBytes: 256 << 20, maxDepth: 48, maxNodes: 10_000_000 };
const G1_LIMITS = { maxBytes: 64 << 20, maxDepth: 64, maxNodes: 2_000_000 };

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const controllerUnit = (transaction, role) => `gjc-successor-controller-${transaction.serviceGeneration}-${role}.service`;

function readStable(path, maximum, allowed) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = fstatSync(fd, { bigint: true });
    check(before.isFile() && before.nlink === 1n && before.size > 0n && before.size <= BigInt(maximum) &&
      allowed.includes(`${before.uid}:${before.gid}:${(before.mode & 0o7777n).toString(8)}`));
    const bytes = readFileSync(fd);
    for (const after of [fstatSync(fd, { bigint: true }), lstatSync(path, { bigint: true })]) {
      check(after.dev === before.dev && after.ino === before.ino && after.size === BigInt(bytes.length) &&
        after.mtimeNs === before.mtimeNs && after.ctimeNs === before.ctimeNs);
    }
    return bytes;
  } finally { closeSync(fd); }
}
// Null only while the administrator has not written the file yet.
function readProvided(path, maximum, mode) {
  try { return readStable(path, maximum, [`0:${UID}:${mode}`]); } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
}

// A credential caught during its replacement is read again on the next turn. The
// store cannot be reopened, so that moment must not end the observer.
// One that stays unreadable is reported once, so it does not look like a missing one.
let unreadable = 0;
function readSession() {
  try {
    const bytes = readStable(SESSION, 16384, [`0:${UID}:640`]);
    unreadable = 0;
    return bytes;
  } catch (error) {
    unreadable = error?.code === 'ENOENT' ? 0 : unreadable + 1;
    if (unreadable === 50) process.stderr.write('LINUX_SUCCESSOR_OBSERVER_CREDENTIAL_UNREADABLE\n');
    return null;
  }
}

// Checked before readiness: after G1 a wrong directory would cost the guest.
function checkDirectory(path, owner, mode, empty) {
  const entry = lstatSync(path, { bigint: true });
  check(entry.isDirectory() && entry.uid === BigInt(owner) && entry.gid === BigInt(UID) && (entry.mode & 0o7777n) === mode &&
    (!empty || readdirSync(path).length === 0));
}

function show(unit, names) {
  const result = spawnSync('/usr/bin/systemctl', ['show', unit, `--property=${names.join(',')}`], {
    cwd: '/', env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' }, stdio: ['ignore', 'pipe', 'pipe'], timeout: 5000, maxBuffer: 4096 });
  check(result.status === 0 && result.stderr.length === 0);
  const rows = result.stdout.toString('ascii').trimEnd().split('\n').map((line) => line.split('='));
  return exact(Object.fromEntries(rows), names);
}

/** Read the predecessor after its exit row; the service decides whether it is retired. */
function readController({ unit, invocationId, pid, startTicks, cgroup }) {
  const state = show(unit, ['LoadState', 'ActiveState', 'MainPID', 'InvocationID']);
  check(state.LoadState !== 'loaded' || state.InvocationID === invocationId);
  let process = null;
  try {
    const text = readFileSync(`/proc/${pid}/stat`, 'latin1');
    if (text.slice(text.lastIndexOf(')') + 2).split(' ')[19] === startTicks) process = { pid, startTicks };
  } catch (error) { check(error?.code === 'ENOENT' || error?.code === 'ESRCH'); }
  let cgroupExists = true;
  try { lstatSync(`/sys/fs/cgroup${cgroup}`); } catch (error) {
    check(error?.code === 'ENOENT');
    cgroupExists = false;
  }
  return { loadState: state.LoadState, activeState: state.ActiveState, mainPid: state.MainPID, process, cgroupExists };
}

function writeSealed(name, bytes) {
  const fd = openSync(`${SEALED}/${name}`, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o400);
  try {
    for (let at = 0; at < bytes.length;) at += writeSync(fd, bytes, at);
    fsyncSync(fd);
  } finally { closeSync(fd); }
}

async function run() {
  assertPinnedRuntime({ entrypoint: ENTRYPOINT, url: import.meta.url, uid: UID, gid: UID, groups: [UID, 999] });
  protectedFile(IPC);
  const invocationId = process.env.INVOCATION_ID;
  check(process.env.CREDENTIALS_DIRECTORY === CREDENTIALS && /^[0-9a-f]{32}$/.test(invocationId ?? '') &&
    readFileSync('/proc/self/cgroup', 'ascii').trim() === `0::/system.slice/${UNIT}`);
  const credential = (name, maximum) => readStable(`${CREDENTIALS}/${name}`, maximum, ['0:0:440', `${UID}:${UID}:400`]);

  const planBytes = credential('plan', 64 * 1024);
  const plan = parseLinuxSuccessorPlan(planBytes);
  const record = exact(parseCanonicalJsonBytes(credential('scope', 64 * 1024), FRAME),
    ['schemaVersion', 'scopeFingerprint', 'scope', 'peerIdentity']);
  const scope = exact(record.scope, ['guest', 'machineId', 'bootId', 'serviceKey', 'registryInvocation']);
  check(readFileSync('/etc/machine-id', 'ascii').trim() === plan.machineId && record.schemaVersion === 1 &&
    record.scopeFingerprint === plan.scopeFingerprint && scope.guest === LINUX_SUCCESSOR_GUEST &&
    scope.machineId === plan.machineId && scope.bootId === plan.bootId && /^[0-9a-f]{64}$/.test(scope.registryInvocation));
  const key = credential('observer', 32);
  check(key.length === 32);
  const observerClient = createLinuxSuccessorPeerClient({ socketPath: LINUX_SUCCESSOR_ACTIVATED_PATHS.observer,
    channel: 'observer', key, scope });
  key.fill(0);

  check(show(UNIT, ['KillMode']).KillMode === 'mixed');
  checkDirectory(SEALED, UID, 0o700n, true);
  checkDirectory('/run/gjc-successor/control', UID, 0o700n, true);
  checkDirectory(G1, 0, 0o750n, false);
  checkDirectory('/run/gjc-successor/observer-ipc', 0, 0o750n, false);
  // Handled from before the store exists: an early stop must also release its lock.
  let stopping = false;
  process.on('SIGTERM', () => { stopping = true; });
  // The one controller that may stop for a hand-over is named before G1, so its
  // PID 1 rows are in the chain from its start.
  const update = plan.transactions.find(({ operation }) => operation === 'update');
  const watched = update === undefined ? {} : { predecessorUnit: controllerUnit(update, 'update') };
  // Ready must mean that this process can sample. The first real sample follows
  // G1, which cannot be repeated, so take one here and keep nothing of it.
  await createLinuxSuccessorObserver({ ...watched, append: async (_record, { previousHeadSha256, proposedHeadSha256 }) =>
    ({ previousHeadSha256, headSha256: proposedHeadSha256, durable: true }) }).sampleFence();
  const store = createLinuxSuccessorObserverStore({ directory: STORE });
  const observer = createLinuxSuccessorObserver({ append: store.append, ...watched });
  check(observer.bootId === plan.bootId);
  const service = createLinuxSuccessorObserverService({ observer, observerClient, readChain: store.readChain, readController,
    transactions: plan.transactions, now: () => performance.now() });
  const self = { unit: UNIT, invocationId, cgroup: `/system.slice/${UNIT}`, pid: process.pid,
    startTicks: observer.sampler.startTicks };
  const planBindingSha256 = sha256(planBytes);

  async function sealG1() {
    const pinBytes = readProvided(`${G1}/pins.json`, 4096, '440');
    if (pinBytes === null) return false;
    const pins = exact(parseCanonicalJsonBytes(pinBytes, FRAME),
      ['schemaVersion', 'collectorSha256', 'snapshotSha256', 'startupWitnessSha256']);
    const snapshotBytes = readProvided(`${G1}/snapshot.json`, G1_LIMITS.maxBytes, '440');
    const startupWitnessBytes = readProvided(`${G1}/startup-witness.json`, 1 << 20, '440');
    check(pins.schemaVersion === 1 && snapshotBytes !== null && startupWitnessBytes !== null &&
      sha256(snapshotBytes) === pins.snapshotSha256 && sha256(startupWitnessBytes) === pins.startupWitnessSha256);
    let anchor;
    await service.sealG1(({ sample, excerpt, clock }) => {
      anchor = collectLinuxSuccessorAnchor({ snapshotBytes, startupWitnessBytes, g1Clock: clock,
        expected: { machineId: plan.machineId, bootId: plan.bootId, collectorSha256: pins.collectorSha256,
          startupWitnessSha256: pins.startupWitnessSha256 },
        sampleBytes: canonicalJsonBytes(sample, FRAME), excerptBytes: canonicalJsonBytes(excerpt, G1_LIMITS) });
      const { head } = parseCanonicalJsonBytes(anchor.documentBytes, G1_LIMITS);
      return { record: parseCanonicalJsonBytes(anchor.g1RecordBytes, FRAME), nextSequence: head.sequence + 1,
        previousJournalFingerprint: head.transactionFingerprint };
    });
    // The controller starts from exactly these bytes; root copies and pins them.
    writeSealed('document.json', anchor.documentBytes);
    writeSealed('retained.json', anchor.retainedBytes);
    writeSealed('g1.json', anchor.g1RecordBytes);
    process.stdout.write('gjc-successor-observer-g1-sealed\n');
    return true;
  }

  let helper = null;
  async function serve(bytes) {
    const session = exact(parseCanonicalJsonBytes(bytes, FRAME),
      ['schemaVersion', 'planBindingSha256', 'bootId', 'transaction', 'controller', 'observer', 'stopPoint']);
    const own = exact(session.observer, ['unit', 'invocationId', 'cgroup']);
    const { operation } = session.transaction;
    check(session.schemaVersion === 1 && session.planBindingSha256 === planBindingSha256 && session.bootId === plan.bootId &&
      Object.keys(own).every((name) => own[name] === self[name]) &&
      [controllerUnit(session.transaction, operation), controllerUnit(session.transaction, 'recover')].includes(session.controller.unit));
    await service.openSession({ transaction: session.transaction, stopPoint: session.stopPoint, controller: session.controller });
    const child = spawn('/usr/bin/python3', ['-I', '-S', IPC, 'server'], { cwd: '/', stdio: ['pipe', 'pipe', 'inherit'],
      env: { PATH: '/usr/bin:/bin', LC_ALL: 'C', INVOCATION_ID: invocationId } });
    helper = child;
    const exited = once(child, 'exit');
    child.stdin.on('error', () => {});
    const send = async (value) => {
      if (!child.stdin.write(Buffer.concat([canonicalJsonBytes(value, FRAME), Buffer.from('\n')]))) {
        await Promise.race([once(child.stdin, 'drain'), exited]);
      }
    };
    try {
      for await (const line of createInterface({ input: child.stdout })) {
        const request = parseCanonicalJsonBytes(Buffer.from(line), FRAME);
        const body = await service.handle(request.operation, request.body, request.sender);
        const context = { schemaVersion: 1, bootId: plan.bootId, sender: self, transactionId: request.transactionId,
          transactionNonce: request.transactionNonce, planBindingSha256, sequence: request.sequence, operation: request.operation };
        if (!STREAMED.has(request.operation)) {
          await send({ ...context, kind: 'response', body });
          continue;
        }
        const payload = canonicalJsonBytes(body, CHAIN), digest = sha256(payload);
        for (let part = 0; part * CHUNK < payload.length; part += 1) {
          await send({ ...context, kind: 'response-chunk', part, offset: part * CHUNK, totalBytes: payload.length,
            sha256: digest, chunk: payload.subarray(part * CHUNK, (part + 1) * CHUNK).toString('base64') });
        }
      }
    } finally {
      // A refused request has no error frame. Closing the pipe ends the helper,
      // and the controller must treat that as an unknown outcome.
      child.stdin.end();
      await exited;
      await service.closeSession();
    }
  }

  process.stdout.write(`gjc-successor-observer-ready:${observer.initialCursor}\n`);

  let sealed = false, active = null;
  const consumed = new Set();
  while (!stopping) {
    check(!observer.failed && !store.failed);
    if (!sealed) sealed = await sealG1();
    else {
      await service.background();
      const bytes = active === null && service.accepting() ? readSession() : null;
      if (bytes !== null && !consumed.has(sha256(bytes))) {
        // Each credential is used once, whether or not its session succeeds.
        consumed.add(sha256(bytes));
        active = serve(bytes).catch(() => process.stderr.write('LINUX_SUCCESSOR_OBSERVER_SESSION_REFUSED\n'))
          .finally(() => { active = null; });
      }
    }
    await delay(Math.min(POLL_MS, service.dueInMs() ?? POLL_MS));
  }
  // Let a request that is already running finish its records before the store closes.
  if (active !== null) {
    helper?.kill();
    await active;
  }
  store.close();
}

try {
  await run();
} catch {
  process.stderr.write('LINUX_SUCCESSOR_OBSERVER_REFUSED\n');
  process.exit(1);
}
