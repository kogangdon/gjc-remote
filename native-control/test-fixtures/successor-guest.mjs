// One qualification guest in memory. Everything between the CLI adapter and the
// operating system is real: the host, the locked session, every step effect, the
// witness, the observer link, the observer with its service and retirement
// module, and the offline verifier. Doubles: the store, the artifact and unit
// natives, PID 1, the process collector, the registry and the signed sources.
// Import it as service-linux-successor-composition.test.js does: its module hooks
// pin the synthetic releases.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { createInterface } from 'node:readline';
import { PassThrough } from 'node:stream';
import { canonicalJsonBytes, canonicalJsonHash, parseCanonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { collectLinuxSuccessorAnchor } from '../../scripts/collect-linux-successor-anchor.mjs';
import { linuxSuccessorEvidenceDigest as digest, verifyLinuxSuccessorEvidence } from '../../scripts/linux-successor-evidence.mjs';
import { inspectLinuxSuccessorJournal } from '../../scripts/linux-successor-journal.mjs';
import { createLinuxSuccessorObserverService } from '../../scripts/linux-successor-observer-service.mjs';
import { createLinuxSuccessorObserver } from '../../scripts/service-linux-successor-observer.mjs';
import { SUCCESSOR_FIXTURE, successorCursor } from '../../scripts/test-fixtures/linux-successor-evidence.mjs';
import { linuxServiceShowArgv, renderLinuxDaemonDropin } from '../src/service-linux.js';
import { FIRST_INSTALL_CONFIGURATION } from '../src/service-linux-first-install-scope.js';
import { FIRST_INSTALL_ARCHIVE, FIRST_INSTALL_MANIFEST } from '../src/service-linux-install-candidate.js';
import {
  createLinuxSuccessorInvokeForTest, LINUX_SUCCESSOR_SERVICE_KEY as KEY, LINUX_SUCCESSOR_UNIT as UNIT,
} from '../src/service-linux-successor-command.js';
import { composeLinuxSuccessorHostOptions } from '../src/service-linux-successor-composition.js';
import { createLinuxSuccessorExecutionHost } from '../src/service-linux-successor-host.js';
import { createLinuxSuccessorObserverLink } from '../src/service-linux-successor-observer-link.js';
import { openLinuxSuccessorSession } from '../src/service-linux-successor-session.js';
import { createSuccessorArtifactNative } from './successor-artifact-native.mjs';
import { firstInstallReportFixture } from './successor-floor.mjs';
import { externalNative } from './successor-lease-proof.mjs';
import { createSuccessorStoreNative } from './successor-store-native.mjs';
import { createSuccessorSystemdNative, SUCCESSOR_SYSTEMD_NATIVE_NAMES, successorManager } from './successor-systemd-native.mjs';

const CONTROL = '/var/lib/gjc-remote/service-control';
const LIMITS = { maxBytes: 64 << 20, maxDepth: 64, maxNodes: 2_000_000 };
const MACHINE = 'b'.repeat(32);
const PLAN = 'd'.repeat(64);
const PROCESS_EXIT = '98e322203f7a4ed290d09fe03c09fe15';
const RUNTIME = FIRST_INSTALL_CONFIGURATION.runtimePath;
const { MESSAGE_ID, SEQNUM_ID } = SUCCESSOR_FIXTURE;
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const encode = (value) => canonicalJsonBytes(value, LIMITS);
const parse = (bytes) => parseCanonicalJsonBytes(bytes, LIMITS);

const dropin = (restart) => renderLinuxDaemonDropin({ configuration: FIRST_INSTALL_CONFIGURATION, restart,
  entrypointPath: `/opt/gjc-remote/releases/${FIRST_INSTALL_ARCHIVE}/daemon/src/daemon.js`,
  releaseFingerprint: FIRST_INSTALL_MANIFEST });

/**
 * One virtual clock for every component: reading it takes a microsecond, and only
 * waiting and full chain reads move it further. The controller and the observer
 * share a thread here but are two processes in a guest, so computing time must not
 * reach the sample gaps. Samples, journalctl and fsync still cost nothing here.
 */
function clockFor(t) {
  const original = process.hrtime.bigint;
  let now = 1_000_000_000_000n;
  process.hrtime.bigint = () => (now += 1000n);
  t.after(() => { process.hrtime.bigint = original; });
  return { ns: () => process.hrtime.bigint(), ms: () => Number(process.hrtime.bigint()) / 1e6,
    advance(ms) { now += BigInt(ms) * 1_000_000n; } };
}

export async function createSuccessorGuest(t, { trust, operations }) {
  const clock = clockFor(t);
  const fixture = await firstInstallReportFixture(t, { pinnedRelease: trust.original.binding,
    dropins: { trial: sha256(dropin('no')), final: sha256(dropin('on-failure')) },
    compatibilityFingerprint: canonicalJsonHash(trust.original.candidate.manifest.compatibility) });
  const snapshot = fixture.documents['protected-running.json'].before;
  const startupWitnessBytes = encode(fixture.documents['startup-witness.json']);
  const boot = snapshot.bootId;
  const boot32 = boot.replaceAll('-', '');
  const plan = operations.map((operation, index) => ({ serviceGeneration: index + 2, operation,
    transactionId: `tx-${operation}`, transactionNonce: String(index + 3).repeat(32) }));

  // CONTROL as the first installation left it.
  const { registration } = snapshot.records;
  const store = createSuccessorStoreNative({ registration: registration.value, registrationFacts: registration.facts });
  const inControl = (path) => path.slice(CONTROL.length + 1).split('/');
  const { entries: history } = snapshot.history;
  for (const { path, identity } of history) store.makeDirectory(inControl(path), identity);
  for (const record of [...Object.values(snapshot.records), ...snapshot.journalEntries,
    ...history.flatMap(({ intent, state }) => intent === undefined ? [state] : [intent, state])]) {
    store.seedFile(inControl(record.path), encode(record.value), record.facts);
  }
  const input = store.openInput();

  // PID 1, its journal and the unit files.
  const units = createSuccessorSystemdNative({ serviceKey: KEY, roles: input.roles, locks: {},
    cgroupPath: `/sys/fs/cgroup/system.slice/${UNIT}` });
  units.set('daemon-template', { state: 'file', bytes: Buffer.from(`template ${fixture.candidate.subjects.networkProfile}`) });
  units.set('daemon-dropin', { state: 'file', bytes: dropin('on-failure') });
  units.set('enablement-link', { state: 'symlink', target: '/etc/systemd/system/gjc-remote-daemon@.service' });
  let cgroup;
  const manager = { queries: 0, reloads: 0, foreign: [], process: null,
    get objects() { return { dropin: units.snapshot('daemon-dropin'), enablementLink: units.snapshot('enablement-link') }; } };
  const load = () => {
    const { dropin: file, enablementLink } = manager.objects;
    manager.loaded = { dropin: file.state === 'file' ? file.bytes.toString('utf8') : null,
      linked: enablementLink.state === 'symlink', foreign: [] };
  };
  function run(daemon) {
    manager.process = { ...daemon, reported: true };
    cgroup = { identity: { device: '30', inode: String(4000 + daemon.pid) }, treeFingerprint: sha256(`tree ${daemon.pid}`), processCount: 1,
      processes: [{ pid: daemon.pid, parentPid: 1, startTime: daemon.startTime, executable: RUNTIME,
        owner: `uid:${input.roles.daemon}`, state: 'S', depth: 0 }] };
    units.setCgroup(cgroup);
    load();
  }
  run({ pid: 42001, startTime: '123456', invocationId: 'c'.repeat(32), startedUs: '20000000' });
  const rows = [];
  const cursor = () => successorCursor(boot32, BigInt(10 + rows.length), SEQNUM_ID);
  const row = (fields) => {
    const number = BigInt(11 + rows.length);
    rows.push({ PRIORITY: '6', UNIT, _BOOT_ID: boot32, _PID: '1', __SEQNUM_ID: SEQNUM_ID, __SEQNUM: String(number),
      __CURSOR: successorCursor(boot32, number, SEQNUM_ID), __MONOTONIC_TIMESTAMP: String(clock.ns() / 1000n),
      ...(fields.UNIT === undefined ? { INVOCATION_ID: manager.process.invocationId } : {}), ...fields });
  };

  // The registry: one epoch per daemon, one announced stop and one retirement each.
  const netns = { device: '4', inode: '200' };
  const socketFor = (trial) => ({ localAddress: '127.0.0.1', localPort: 13791, remoteAddress: '127.0.0.1',
    remotePort: 40000 + trial, inode: String(500 + trial * 2), fds: [9] });
  const registry = { stops: [], retirements: [], epochs: [{ socket: socketFor(1) }] };
  const commands = [];
  let stopFailure = null;
  const properties = linuxServiceShowArgv(UNIT)[3].slice('--property='.length).split(',');
  const invoke = createLinuxSuccessorInvokeForTest({ unit: UNIT }, (_program, [verb]) => {
    let text = '';
    if (verb === 'show') {
      const values = successorManager(manager);
      text = `${properties.map((name) => `${name}=${values[name] ?? ''}`).join('\n')}\n`;
    } else {
      commands.push(verb);
      if (verb === 'stop' && stopFailure !== null) return stopFailure;
      if (verb === 'daemon-reload') {
        manager.reloads += 1;
        load();
        if (manager.process !== null) manager.process = { ...manager.process, reported: false };
      } else if (verb === 'stop') {
        row({ MESSAGE_ID: MESSAGE_ID.stopping, JOB_TYPE: 'stop', MESSAGE: `Stopping ${UNIT}...` });
        row({ MESSAGE_ID: MESSAGE_ID.success, MESSAGE: `${UNIT}: Deactivated successfully.` });
        row({ MESSAGE_ID: MESSAGE_ID.stopped, JOB_TYPE: 'stop', JOB_RESULT: 'done', MESSAGE: `Stopped ${UNIT}.` });
        manager.process = null;
        units.setCgroup(null);
      } else {
        assert.equal(verb, 'start');
        const trial = registry.epochs.length;
        clock.advance(1);
        const at = clock.ns();
        run({ pid: 42000 + trial, startTime: String(123456 + trial), invocationId: sha256(`invocation ${trial}`).slice(0, 32),
          startedUs: String(at / 1000n) });
        row({ MESSAGE_ID: MESSAGE_ID.started, JOB_TYPE: 'start', JOB_RESULT: 'done', MESSAGE: `Started ${UNIT}.` });
        registry.epochs[trial - 1].events = Object.fromEntries(['registeredAtNs', 'registerOkAtNs', 'pingAtNs', 'pongAtNs']
          .map((name, index) => [name, String(at + BigInt(index + 1))]));
        clock.advance(1);
      }
    }
    return { pid: 99, status: 0, signal: null, stdout: Buffer.from(text), stderr: Buffer.alloc(0) };
  });

  const processOf = (pid, uid, startTime, path, captured) => ({ pid, parentPid: 1, startTime, uid, gid: uid, groups: [uid],
    executable: path, image: { device: '1', inode: '100', size: '30', mode: 0o100555, uid: 0, gid: 0, sha256: sha256(path) },
    bootId: `linux:${boot}`, netns, cgroup: captured.cgroup, socket: captured.socket, observedAtNs: String(clock.ns()), collectorUid: uid });
  const peer = (socket) => processOf(700, input.roles.bot, '900', '/usr/bin/node', { socket,
    cgroup: { path: '/sys/fs/cgroup/system.slice/gjc-first-install-registry.service', identity: { device: '30', inode: '3999' } } });
  const peerIdentity = peer(null);
  const captureProcess = Object.freeze(({ pid, expectedUid, socket: query }) => {
    const daemon = manager.process;
    assert.ok(daemon !== null && pid === daemon.pid && expectedUid === input.roles.daemon);
    return processOf(pid, expectedUid, daemon.startTime, RUNTIME,
      { cgroup: { path: `/sys/fs/cgroup/system.slice/${UNIT}`, identity: cgroup.identity },
        socket: query === null ? null : { ...query, inode: String(501 + registry.epochs.length * 2), fds: [7] } });
  });
  const scope = { guest: 'gjc-issue240-successor', machineId: MACHINE, bootId: boot, serviceKey: KEY, registryInvocation: '2'.repeat(64) };
  let challenges = 0;
  const seal = (channel) => (operation, fields) => ({ channel, mac: 'a'.repeat(64),
    body: { ...fields, schemaVersion: 1, operation, scope, challenge: sha256(`challenge ${challenges += 1}`) } });
  const transitionClient = Object.freeze({ seal: seal('transition'),
    async request(operation, { trial, retirementCommitment }) {
      if (operation === 'arm') {
        assert.equal(trial, registry.epochs.length + 1);
        assert.equal(retirementCommitment, registry.retirements.at(-1).retirementCommitment);
        registry.epochs.push({ socket: socketFor(trial), armedAtNs: String(clock.ns()), events: null });
        return { armedAtNs: registry.epochs.at(-1).armedAtNs };
      }
      assert.equal(trial, registry.epochs.length);
      const { socket, armedAtNs, events } = registry.epochs.at(-1);
      if (operation === 'identify') return { trial, socketGeneration: trial, socket };
      assert.equal(operation, 'observe');
      const seen = peer(events === null ? null : socket);
      return { trial, armedAtNs, state: events === null ? 'armed' : 'pong', socketGeneration: events === null ? null : trial,
        events, peer: seen, snapshotAtNs: String(clock.ns()) };
    },
    async send({ body }) {
      const { schemaVersion, operation, ...committed } = body;
      assert.equal(operation, 'stop-expect');
      const response = { stopExpectedAtNs: String(clock.ns()), stopCommitment: canonicalJsonHash(committed) };
      registry.stops.push({ request: body, response });
      return { ...response, observerMac: 'f'.repeat(64) };
    } });
  const observerClient = { seal: seal('observer'), verifyStop: (_request, _response, mac) => mac === 'f'.repeat(64),
    async send({ body }) {
      const closedAtNs = registry.stops.at(-1).response.stopExpectedAtNs;
      const response = { retirementCommitment: digest({ statement: body, closedAtNs }), closedAtNs };
      registry.retirements.push(response);
      return response;
    } };

  // Published releases: the original from G1 and what the update publishes.
  const artifact = createSuccessorArtifactNative({ device: trust.original.binding.directoryIdentity.device });
  const originalBinding = snapshot.records.references.value.current.artifacts[0];
  const { artifactFingerprint } = trust.successor.binding;
  const readers = new Map();
  function reader() {
    const directoryIdentity = artifact.releaseIdentity(artifactFingerprint);
    const published = directoryIdentity !== null;
    if (!readers.has(published)) {
      const publications = [{ binding: originalBinding, candidate: trust.original.candidate, payloads: trust.original.payloads }];
      if (published) {
        publications.push({ binding: { ...trust.successor.binding, directoryIdentity }, candidate: trust.successor.candidate,
          payloads: trust.successor.payloads });
      }
      readers.set(published, externalNative(publications, snapshot.records.manifest.value.roles));
    }
    return readers.get(published);
  }
  const external = (name) => (...args) => reader().wrap({})[name](...args);
  const inStore = (handle) => store.ownsHandle(handle);
  const lock = artifact.locks.artifact;
  let stuckLock = null;
  const native = { ...artifact.native, ...store.native,
    ...Object.fromEntries(SUCCESSOR_SYSTEMD_NATIVE_NAMES.map((name) => [name, units.native[name]])),
    ...Object.fromEntries(['open_service_external_root', 'read_service_external_object', 'read_file_facts_no_follow',
      'verify_exact_service_acl'].map((name) => [name, external(name)])),
    open_successor_artifact_root: (_control, kind) => artifact.native.open_successor_artifact_root(artifact.control, kind),
    open_service_directory: (parent, name, access, expected, held) => inStore(parent)
      ? store.native.open_service_directory(parent, name, access, expected, held)
      : artifact.native.open_service_directory(parent, name, access, expected, lock),
    list_service_directory: (directory, maximum, held) => inStore(directory)
      ? store.native.list_service_directory(directory, maximum, held)
      : artifact.native.list_service_directory(directory, maximum, lock),
    begin_service_artifact_write: (parent, name, size, hash) => artifact.native.begin_service_artifact_write(parent, name, size, hash, lock),
    seal_service_directory: (handle, identity) => artifact.native.seal_service_directory(handle, identity, lock),
    publish_service_directory_no_replace: (from, to, name, identity) =>
      artifact.native.publish_service_directory_no_replace(from, to, name, identity, lock),
    close_service_handle(handle) {
      if (handle === stuckLock) throw Object.assign(new Error('close'), { writes: 0, ambiguous: true });
      if (inStore(handle)) return store.native.close_service_handle(handle);
      if (artifact.handles().includes(handle)) return artifact.native.close_service_handle(handle);
      for (const { handles } of readers.values()) if (handles.delete(handle)) return undefined;
      return units.closeScope(handle);
    } };

  // The observer with its one chain, sealed after G1.
  const records = [];
  let head = '0'.repeat(64);
  const facts = (kind) => {
    const object = units.snapshot(kind);
    if (object.facts === null) return null;
    const { device, inode, mode } = object.facts;
    return { dev: device, ino: inode, mode: String(mode), uid: '0', sha256: sha256(object.bytes ?? object.target) };
  };
  const controllerFor = ({ serviceGeneration }, operation) => {
    const unit = `gjc-successor-controller-${serviceGeneration}-${operation}.service`;
    return { unit, invocationId: sha256(unit).slice(0, 32), cgroup: `/system.slice/${unit}` };
  };
  const predecessorUnit = operations[0] === 'update' ? controllerFor(plan[0], 'update').unit : null;
  const watched = [UNIT, predecessorUnit];
  const observer = createLinuxSuccessorObserver({ ...(predecessorUnit === null ? {} : { predecessorUnit }),
    async append(record, expected) {
      assert.equal(expected.previousHeadSha256, head);
      const previousHeadSha256 = head;
      records.push(record);
      head = digest(record);
      return { previousHeadSha256, headSha256: head, durable: true };
    },
    source: {
      readBootId: () => boot, readSampler: (pid) => ({ pid, startTicks: '9999' }), readCursor: () => successorCursor(boot32, 10n, SEQNUM_ID),
      readClocks() {
        const at = clock.ns();
        return { monotonicNs: String(at), boottimeNs: String(at + 5n), monotonicAfterNs: String(at) };
      },
      readSample() {
        const live = manager.process;
        const values = successorManager(manager);
        return { manager: { ...Object.fromEntries(['ActiveState', 'ControlGroup', 'InvocationID', 'LoadState', 'MainPID',
          'NeedDaemonReload', 'Restart', 'SubState', 'UnitFileState'].map((name) => [name, values[name]])),
        ExecMainCode: '0', ExecMainPID: values.MainPID, ExecMainStartTimestampMonotonic: live?.startedUs ?? '0', ExecMainStatus: '0',
        NRestarts: '0', Result: 'success' }, managerLogLevel: 'info', unitLogLevelMax: '-1',
        process: live === null ? null : { pid: live.pid, startTicks: live.startTime }, cgroupExists: live !== null,
        objects: { dropin: facts('daemon-dropin'), enablementLink: facts('enablement-link'), template: facts('daemon-template') } };
      },
      readJournalRange(fromCursor) {
        const from = BigInt(`0x${/;i=([0-9a-f]+);/.exec(fromCursor)[1]}`);
        const read = rows.filter((item) => BigInt(item.__SEQNUM) > from), last = from + BigInt(read.length);
        // The range counts every row; only the watched units' rows are kept.
        return { fromCursor, toCursor: read.at(-1)?.__CURSOR ?? fromCursor, records: read.filter((item) => watched.includes(item.UNIT)),
          range: { seqnumId: SEQNUM_ID, firstSeqnum: String(from + 1n), lastSeqnum: String(last), count: read.length, lossNotices: 0 } };
      },
    },
  });
  // A verified read of 4,000 records took about 450 ms, so a read is not free here.
  const readChain = () => { clock.advance(450); return records; };
  const service = createLinuxSuccessorObserverService({ observer, observerClient, readChain, transactions: plan, now: clock.ms,
    readController: async () => ({ loadState: 'loaded', activeState: 'failed', mainPid: '0', process: null, cgroupExists: false }) });
  row({ MESSAGE_ID: MESSAGE_ID.started, JOB_TYPE: 'start', JOB_RESULT: 'done', MESSAGE: `Started ${UNIT}.` });
  let anchor;
  await service.sealG1(({ sample, excerpt, clock: g1Clock }) => {
    anchor = collectLinuxSuccessorAnchor({ snapshotBytes: encode(snapshot), startupWitnessBytes, g1Clock,
      expected: { machineId: MACHINE, bootId: boot, collectorSha256: snapshot.actor.codeSha256,
        startupWitnessSha256: sha256(startupWitnessBytes) },
      sampleBytes: encode(sample), excerptBytes: encode(excerpt) });
    const { head: published } = parse(anchor.documentBytes);
    return { record: parse(anchor.g1RecordBytes), nextSequence: published.sequence + 1,
      previousJournalFingerprint: published.transactionFingerprint };
  });
  // While a controller waits, the observer keeps its half-second cadence.
  async function wait(ms) {
    for (let passed = 0; passed < ms; passed += 500) {
      clock.advance(500);
      await service.background();
    }
  }

  const saved = { journal: { document: anchor.documentBytes, retained: anchor.retainedBytes }, checkpoint: null,
    delegations: new Map(), recoveryDelegationSha256: null };
  const requests = [];

  const recordAt = (...path) => JSON.parse(store.bytesAt(path));
  const { target, roles } = fixture.candidate.subjects;
  /** The installed state that an administrator reads before writing a request. */
  function installed(operation) {
    const { serviceGeneration, manifestFingerprint } = recordAt('manifest', KEY, 'current.json');
    return { serviceGeneration, currentManifestFingerprint: manifestFingerprint,
      resourceProof: recordAt('manifest', KEY, 'current-resource.json').resourceProof,
      ...(operation === 'update'
        ? { applicationSequenceFloor: recordAt('floor', 'application-linux-x64.json').committedSequence } : {}),
      ...(operation === 'rollback'
        ? { predecessorManifestFingerprint: recordAt('reference', `${KEY}.json`).previous.artifacts[0].manifestFingerprint } : {}) };
  }

  /**
   * Run one transaction in its own controller, as the launcher and the CLI adapter
   * would. `stale` replaces fields of the stated state; `keep` replaces saving the journal;
   * `lockStuck` makes the release of the service-key lock fail when the session closes;
   * `stopResult` is returned for `systemctl stop` instead of stopping the daemon.
   */
  async function transact(operation, stopPoint = 'none',
    { stale = {}, keep = (value) => { saved.journal = value; }, lockStuck = false, stopResult = null } = {}) {
    stopFailure = stopResult;
    const recovering = operation === 'recover';
    const transaction = recovering ? plan[0] : plan.find((item) => item.operation === operation);
    const { transactionId, transactionNonce } = transaction;
    const controller = controllerFor(transaction, operation);
    const self = { ...controller, pid: 8181 + transaction.serviceGeneration, startTicks: '818100' };
    for (let tries = 0; !service.accepting(); tries += 1) {
      assert.ok(tries < 200, 'the observer never accepts this controller');
      await wait(500);
    }
    const logged = { UNIT: controller.unit, INVOCATION_ID: controller.invocationId };
    row({ ...logged, MESSAGE_ID: MESSAGE_ID.started, JOB_TYPE: 'start', JOB_RESULT: 'done', MESSAGE: `Started ${controller.unit}.` });
    await service.openSession({ transaction, stopPoint, controller });
    const helpers = [];
    // The IPC helper: canonical frames in both directions, one request at a time.
    function openLink(readJournal) {
      const helper = Object.assign(new EventEmitter(), { stdin: new PassThrough(), stdout: new PassThrough() });
      helpers.push(helper);
      const lines = createInterface({ input: helper.stdin });
      let queue = Promise.resolve();
      lines.on('line', (line) => {
        queue = queue.then(async () => {
          const { body, ...context } = parse(Buffer.from(line));
          requests.push(context.operation);
          const answer = await service.handle(context.operation, body, self);
          const frames = [];
          if (context.operation === 'sampleFence' || context.operation === 'readChain') {
            const bytes = encode(answer);
            for (let offset = 0; offset < bytes.length; offset += 45 * 1024) {
              frames.push({ part: frames.length, offset, totalBytes: bytes.length, sha256: sha256(bytes),
                chunk: bytes.subarray(offset, offset + 45 * 1024).toString('base64') });
            }
          } else frames.push({ body: answer });
          for (const frame of frames) helper.stdout.write(`${encode({ ...context, ...frame })}\n`);
        }).catch(() => { helper.stdout.end(); });
      });
      lines.on('close', () => { helper.stdout.end(); helper.emit('exit', 0); });
      return createLinuxSuccessorObserverLink({ helper, readJournal, now: clock.ms, wait,
        binding: { transactionId, transactionNonce, planBindingSha256: PLAN } });
    }

    const delegation = { operation, stopPoint, transactionId, transactionNonce, anchorFingerprint: anchor.anchorFingerprint };
    const authorityFingerprint = canonicalJsonHash(delegation);
    saved.delegations.set(authorityFingerprint, encode(delegation));
    if (recovering) saved.recoveryDelegationSha256 = authorityFingerprint;
    const grant = { ...delegation, authorityFingerprint, delegationSha256: authorityFingerprint, acceptServiceDisruption: true };
    const host = createLinuxSuccessorExecutionHost(composeLinuxSuccessorHostOptions({ operation, transaction, transactions: plan,
      machineId: MACHINE, bootId: boot, g1: { sha256: sha256(anchor.g1RecordBytes), sampler: observer.sampler }, self,
      sessionInput: { native, ...input }, openLink,
      openSession(value) {
        const session = openLinuxSuccessorSession(value);
        units.setContext({ roles: session.roles, locks: session.locks });
        if (lockStuck) stuckLock = session.locks.serviceKey;
        return session;
      },
      invoke, transitionClient, peerIdentity, captureProcess, inspectAuthority: () => grant,
      inspectSource: async (generation) => (generation === 1 ? trust.original : trust.successor).candidate,
      readCursor: cursor, nowMs: () => Math.floor(clock.ms()), wait,
      state: { readJournal: () => ({ ...saved.journal }), saveJournal: keep,
        readCheckpoint: () => ({ ...saved.checkpoint }), saveCheckpoint(value) { saved.checkpoint = value; },
        readDelegation: (fingerprint) => saved.delegations.get(fingerprint) } }));
    const authority = Object.freeze({});
    try {
      if (!recovering) {
        return await host[operation](Object.freeze({ schemaVersion: 1, target, roles,
          expected: { ...installed(operation), ...stale }, acceptServiceDisruption: true }), authority);
      }
      // The fixed sequence of the CLI adapter.
      const last = parse(saved.checkpoint.document).entries.at(-1);
      const request = Object.freeze({ schemaVersion: 1, target, roles,
        expected: { transactionId, journalFingerprint: last.transactionFingerprint }, acceptServiceDisruption: true });
      const checkpoint = await host.precheckRecovery(request, authority);
      const authorization = await host.authenticateRecoveryDelegation({ request, authority, checkpoint });
      const predecessorRetirement = await host.confirmPredecessorRetirement({ request, authority, checkpoint, authorization });
      const context = Object.freeze({ request, authority, checkpoint, authorization, predecessorRetirement });
      return await host.withRecoverySession(context, async (session) => {
        const revalidation = await host.revalidateRecoveryCheckpoint({ ...context, session });
        return (await host.resumeRecovery({ ...context, revalidation, session })).result;
      });
    } catch (error) {
      clock.advance(1);
      row({ ...logged, PRIORITY: '5', MESSAGE_ID: PROCESS_EXIT,
        MESSAGE: `${controller.unit}: Main process exited, code=exited, status=1/FAILURE` });
      throw error;
    } finally {
      for (const helper of helpers) helper.stdin.end();
      await service.closeSession();
    }
  }

  /** What the host checks after the run: the kept journal and the whole chain. */
  function verify() {
    const { journal, checkpoint, recoveryDelegationSha256 } = saved;
    const { point, fenceHeadSha256, predecessor, document, retained } = checkpoint ?? {};
    return { journal: inspectLinuxSuccessorJournal(journal.document, journal.retained),
      evidence: verifyLinuxSuccessorEvidence({ records, headSha256: head, journal, recoveryDelegationSha256,
        checkpoint: checkpoint === null ? null : { point, journal: { document, retained }, fenceHeadSha256, predecessor } }) };
  }

  return { transact, verify, store, units, artifact, commands, requests, registry, records,
    manifest: () => recordAt('manifest', KEY, 'current.json').applicationManifestFingerprint,
    references: () => recordAt('reference', `${KEY}.json`),
    openHandles: () => store.openHandles() + artifact.handles().filter((handle) => !handle.closed).length +
      [...readers.values()].reduce((count, { handles }) => count + handles.size, 0),
    namesAt: (kind) => store.namesAt([kind, KEY]) };
}
