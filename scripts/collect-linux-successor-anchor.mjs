// Assemble the V3 G1 snapshot anchor and the initial successor journal from
// already-collected, read-only observer inputs. This is not a live guest
// collector: it opens no service interface and never writes service CONTROL.
// Machine identity, boot, and management-collector expectations must come from
// an independently authenticated administrator source. The G1 sampler account
// and its pre-G1 lifetime are not authenticated by this artifact; the command
// itself is restricted to UID 1000 and the sampled chain still needs external
// retention and review.
//
// Command:
// node scripts/collect-linux-successor-anchor.mjs --snapshot FILE --sample FILE
//   --excerpt FILE --startup-witness FILE --machine-id HEX32 --boot-id UUID
//   --collector-sha256 HEX64 --startup-witness-sha256 HEX64 --g1-monotonic-ns DECIMAL
//   --g1-boottime-ns DECIMAL --g1-monotonic-after-ns DECIMAL
import { constants as fsConstants } from 'node:fs';
import { createHash } from 'node:crypto';
import { lstat, open } from 'node:fs/promises';
import { types } from 'node:util';
import { isAbsolute, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalJsonBytes, canonicalJsonHash, parseCanonicalJsonBytes } from '../shared/strict-json.js';
import { LINUX_PACKAGE_PROFILE } from '../shared/service-lifecycle-envelope.js';
import { JSON_LIMITS, validateFirstInstallSnapshot, validateInstallWitnessContinuity } from './linux-first-install-snapshot.mjs';
import { inspectLinuxSuccessorJournal } from './linux-successor-journal.mjs';
import {
  LINUX_SUCCESSOR_EVIDENCE_PROFILE, linuxSuccessorEvidenceDigest,
  linuxSuccessorG1PhysicalFingerprint, verifyLinuxSuccessorEvidence,
} from './linux-successor-evidence.mjs';

const JOURNAL_LIMITS = Object.freeze({ maxBytes: 16 << 20, maxDepth: 48, maxNodes: 500000 });
const BUNDLE_LIMITS = Object.freeze({ maxBytes: 48 << 20, maxDepth: 64, maxNodes: 2_000_000 });
const RECORD_LIMITS = Object.freeze({ maxBytes: 1 << 20, maxDepth: 16, maxNodes: 200000 });
const ZERO = '0'.repeat(64);
const HASH = /^[0-9a-f]{64}$/;
const MACHINE = /^[0-9a-f]{32}$/;
const BOOT = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const UINT = /^(?:0|[1-9][0-9]{0,19})$/;
const typedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype);
const byteLengthOf = Object.getOwnPropertyDescriptor(typedArrayPrototype, 'byteLength').get;
const bufferOf = Object.getOwnPropertyDescriptor(typedArrayPrototype, 'buffer').get;
const sha256Bytes = value => createHash('sha256').update(value).digest('hex');

function invalid() {
  throw new Error('LINUX_SUCCESSOR_ANCHOR_INVALID');
}
function requireValue(value) {
  if (!value) invalid();
}
function exact(value, keys) {
  requireValue(value !== null && typeof value === 'object' && !Array.isArray(value) && !types.isProxy(value) &&
    Object.getPrototypeOf(value) === Object.prototype && Reflect.ownKeys(value).length === keys.length);
  const result = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    requireValue(descriptor?.enumerable && Object.hasOwn(descriptor, 'value'));
    result[key] = descriptor.value;
  }
  return result;
}
function tick(value) {
  requireValue(typeof value === 'string' && UINT.test(value));
  return BigInt(value);
}
function bytes(value, limits, pin = null) {
  requireValue(!types.isProxy(value) && Buffer.isBuffer(value));
  let length, backing;
  try {
    length = byteLengthOf.call(value);
    backing = bufferOf.call(value);
  } catch {
    invalid();
  }
  requireValue(backing instanceof ArrayBuffer && Number.isSafeInteger(length) && length > 0 && length <= limits.maxBytes);
  const owned = Buffer.alloc(length);
  owned.set(value);
  if (pin !== null) requireValue(createHash('sha256').update(owned).digest('hex') === pin);
  return parseCanonicalJsonBytes(owned, limits);
}
function profileRecord(value, kind, index, previous, bootId, sampler) {
  requireValue(value !== null && typeof value === 'object' && !Array.isArray(value) && !types.isProxy(value));
  requireValue(value.schemaVersion === 1 && value.profile === LINUX_SUCCESSOR_EVIDENCE_PROFILE && value.kind === kind &&
    value.index === index && value.previous === previous && value.bootId === bootId);
  if (sampler !== null) {
    requireValue(canonicalJsonHash(value.sampler, RECORD_LIMITS) === canonicalJsonHash(sampler, RECORD_LIMITS));
  }
}
/** Check one G1 snapshot against its boot and collector pins; shared with the live collector. */
export function validateLinuxSuccessorG1Snapshot(snapshot, { bootId, collectorSha256 }) {
  const manifest = snapshot.records?.manifest?.value;
  const artifacts = snapshot.records?.references?.value?.current?.artifacts;
  requireValue(Array.isArray(artifacts) && artifacts.length === 2);
  const candidate = {
    subjects: {
      serviceKey: manifest?.serviceKey,
      roles: manifest?.roles,
      configuration: manifest?.configuration,
    },
    release: { treeFingerprint: artifacts[0].treeFingerprint },
    template: { staged: { sha256: artifacts[1].artifactFingerprint } },
  };
  requireValue(candidate.subjects.roles?.management?.value === 'uid:1000' && snapshot.actor?.uid === 1000 &&
    snapshot.actor?.codeSha256 === collectorSha256);
  const binding = { collectors: { management: collectorSha256 }, evidenceProfile: LINUX_PACKAGE_PROFILE };
  return { candidate, origin: validateFirstInstallSnapshot(snapshot, candidate, binding, bootId) };
}
function requireLinuxUid1000() {
  requireValue(process.platform === 'linux' && process.arch === 'x64' && typeof process.getuid === 'function' &&
    process.getuid() === 1000 && process.geteuid() === 1000);
}

/**
 * Assemble one immutable G1 anchor and its initial, empty successor journal.
 * All byte inputs must be canonical JSON captured before this call. The first
 * two observer records must be sample (index 0) then excerpt (index 1); the
 * supplied clock triple is the observer's read-only monotonic-before,
 * boottime, and monotonic-after read bracket for the g1 marker.
 * `expected` is an independent administrator-held expectation, never inferred
 * from the snapshot. The machine ID is committed into the anchor but is not
 * present in the sample schema and cannot be authenticated by this function.
 * The excerpt is passed through unchanged: its records contain only the
 * selected PID-1 daemon/controller rows, while its range counts and cursors
 * describe the unfiltered read.
 *
 * The function only validates/assembles bytes. It has no filesystem, process,
 * service, journal, or CONTROL write effects.
 */
export function collectLinuxSuccessorAnchor(input) {
  try {
    const fields = exact(input, ['expected', 'snapshotBytes', 'startupWitnessBytes', 'sampleBytes', 'excerptBytes', 'g1Clock']);
    const expected = exact(fields.expected, ['machineId', 'bootId', 'collectorSha256', 'startupWitnessSha256']);
    requireValue(typeof expected.startupWitnessSha256 === 'string' && HASH.test(expected.startupWitnessSha256));
    requireValue(typeof expected.machineId === 'string' && MACHINE.test(expected.machineId) &&
      typeof expected.bootId === 'string' && BOOT.test(expected.bootId) &&
      typeof expected.collectorSha256 === 'string' && HASH.test(expected.collectorSha256));
    const clock = exact(fields.g1Clock, ['monotonicNs', 'boottimeNs', 'monotonicAfterNs']);
    const g1Mono = tick(clock.monotonicNs), g1Boot = tick(clock.boottimeNs), g1MonoAfter = tick(clock.monotonicAfterNs);
    requireValue(g1Boot >= g1Mono);
    requireValue(g1MonoAfter >= g1Mono && g1MonoAfter - g1Mono <= 10_000n);

    const snapshot = bytes(fields.snapshotBytes, JSON_LIMITS);
    const startupWitness = bytes(fields.startupWitnessBytes, RECORD_LIMITS, expected.startupWitnessSha256);
    const sample = bytes(fields.sampleBytes, RECORD_LIMITS);
    const excerpt = bytes(fields.excerptBytes, RECORD_LIMITS);
    profileRecord(sample, 'sample', 0, ZERO, expected.bootId, null);
    profileRecord(excerpt, 'excerpt', 1, linuxSuccessorEvidenceDigest(sample), expected.bootId, sample.sampler);
    requireValue(sample.sampler !== null && typeof sample.sampler === 'object' && !types.isProxy(sample.sampler) &&
      Number.isSafeInteger(sample.sampler.pid) && sample.sampler.pid >= 1 && typeof sample.sampler.startTicks === 'string' &&
      /^[1-9][0-9]{0,19}$/.test(sample.sampler.startTicks));
    requireValue(sample.bootId === expected.bootId && excerpt.bootId === expected.bootId &&
      tick(snapshot.atBootNs) <= tick(sample.boottimeNs) && tick(snapshot.atBootNs) <= g1Boot &&
      g1Mono >= tick(excerpt.monotonicAfterNs) && g1Boot >= tick(excerpt.boottimeNs));

    const { candidate, origin } = validateLinuxSuccessorG1Snapshot(snapshot, expected);

    const startup = snapshot.records.startup.value;
    const resource = snapshot.records.resource.value;
    const witness = exact(startupWitness, ['schemaVersion', 'kind', 'collectorSha256', 'peerCollectorSha256', 'trial',
      'applicationWitness', 'journalEvidence', 'preEnableWitness', 'preEnableJournalEvidence']);
    requireValue(witness.schemaVersion === 1 && witness.kind === 'gjc-first-install-startup-observation' &&
      HASH.test(witness.collectorSha256) && HASH.test(witness.peerCollectorSha256) &&
      canonicalJsonHash(witness.applicationWitness, RECORD_LIMITS) === startup.applicationEvidenceFingerprint);
    const trial = exact(witness.trial, ['unitName', 'bootId', 'boundaryMs', 'preStartCursor', 'invocationId', 'mainPid',
      'mainStartTime', 'executable', 'owner', 'cgroupPath', 'cgroupIdentity', 'treeFingerprint', 'cgroupTreeFingerprint',
      'cgroupMemberFingerprint', 'transactionFingerprint', 'resourceFingerprint', 'releaseFingerprint']);
    const unit = `gjc-remote-daemon@${candidate.subjects.serviceKey}.service`;
    const startupPlatformFingerprint = canonicalJsonHash({
      kind: 'linux-platform-evidence/v1',
      unitName: trial.unitName,
      transactionFingerprint: trial.transactionFingerprint,
      invocationId: trial.invocationId,
      mainPid: trial.mainPid,
      cgroupPath: trial.cgroupPath,
      cgroupIdentity: trial.cgroupIdentity,
      cgroupTreeFingerprint: trial.cgroupTreeFingerprint,
      cgroupMemberFingerprint: trial.cgroupMemberFingerprint,
      preStartCursor: trial.preStartCursor,
    });
    const trialStart = origin.journal.find(entry => entry.phase === 'trial-start-observed' && entry.substep === 'observed');
    requireValue(trial.unitName === unit && trial.bootId === `linux:${expected.bootId}` &&
      trial.mainPid === sample.process?.pid && trial.mainStartTime === sample.process?.startTicks &&
      trial.invocationId === sample.manager.InvocationID && trial.cgroupPath === `/sys/fs/cgroup${sample.manager.ControlGroup}` &&
      trial.executable === candidate.subjects.configuration.runtimePath && trial.owner === candidate.subjects.roles.daemon.value &&
      trialStart !== undefined && trial.transactionFingerprint === trialStart.transactionFingerprint &&
      trial.resourceFingerprint === trialStart.transition.platformResourceFingerprint &&
      startup.platformEvidenceFingerprint === startupPlatformFingerprint);
    const processEpochFingerprint = canonicalJsonHash({
      kind: 'linux-process-epoch/v1',
      pid: trial.mainPid,
      startTime: trial.mainStartTime,
      executable: trial.executable,
      owner: trial.owner,
    });
    requireValue(sample.process !== null && sample.manager.InvocationID !== '' &&
      sample.manager.MainPID === String(sample.process.pid) && sample.manager.ExecMainPID === String(sample.process.pid) &&
      startup.processEpochFingerprint === processEpochFingerprint);

    const observedResource = {
      kind: 'linux-service-resource/v1',
      component: 'daemon',
      serviceKey: candidate.subjects.serviceKey,
      botUnitSha256: null,
      templateSha256: candidate.template.staged.sha256,
      dropinSha256: sample.objects.dropin?.sha256,
      enablementLink: sample.objects.enablementLink === null ? 'absent' : 'owned',
    };
    requireValue(sample.objects.dropin !== null && sample.objects.template !== null &&
      sample.objects.template.sha256 === candidate.template.staged.sha256 &&
      sample.objects.enablementLink !== null && resource.platformResourceFingerprint === canonicalJsonHash(observedResource));
    const preEnableResource = canonicalJsonHash({ ...observedResource, enablementLink: 'absent' });
    validateInstallWitnessContinuity(witness);
    for (const [receipt, journal, fingerprint] of [
      [witness.applicationWitness, witness.journalEvidence, trial.resourceFingerprint],
      [witness.preEnableWitness, witness.preEnableJournalEvidence, preEnableResource],
    ]) {
      requireValue(receipt.kind === 'gjc-linux-install-application-witness/v1' &&
        receipt.operationId === witness.applicationWitness.operationId && receipt.unitName === unit &&
        receipt.transactionFingerprint === trial.transactionFingerprint && receipt.bootId === trial.bootId &&
        receipt.invocationId === trial.invocationId && receipt.resourceFingerprint === fingerprint &&
        receipt.journalEvidenceFingerprint === canonicalJsonHash(journal, RECORD_LIMITS) &&
        receipt.originalBoundaryFingerprint === canonicalJsonHash(journal.originalBoundary) &&
        journal.manager.resourceFingerprint === fingerprint && journal.manager.invocationId === trial.invocationId &&
        journal.manager.mainPid === trial.mainPid && journal.manager.unitName === unit &&
        journal.originalBoundary.boundaryMs === trial.boundaryMs && journal.originalBoundary.preStartCursor === trial.preStartCursor &&
        Array.isArray(journal.journalRecords) && journal.journalRecords.length > 0);
    }

    const installation = {
      serviceKey: candidate.subjects.serviceKey,
      roles: candidate.subjects.roles,
      configuration: candidate.subjects.configuration,
      treeFingerprint: candidate.release.treeFingerprint,
      templateSha256: candidate.template.staged.sha256,
    };
    const anchor = {
      machine: expected.machineId,
      boot: expected.bootId,
      installation,
      collector: expected.collectorSha256,
      physicalFingerprint: ZERO,
      snapshot,
    };
    anchor.physicalFingerprint = linuxSuccessorG1PhysicalFingerprint(anchor, sample);
    const anchorFingerprint = canonicalJsonHash(anchor, JOURNAL_LIMITS);
    const head = snapshot.records.journalHead.value;
    const document = { anchor, entries: [], head };
    const retained = { anchorFingerprint, headFingerprint: head.headFingerprint, pendingFingerprint: null };
    const documentBytes = canonicalJsonBytes(document, JOURNAL_LIMITS);
    const retainedBytes = canonicalJsonBytes(retained, JOURNAL_LIMITS);

    const g1Record = {
      schemaVersion: 1,
      profile: LINUX_SUCCESSOR_EVIDENCE_PROFILE,
      index: 2,
      previous: linuxSuccessorEvidenceDigest(excerpt),
      kind: 'g1',
      bootId: expected.bootId,
      sampler: sample.sampler,
      monotonicNs: clock.monotonicNs,
      boottimeNs: clock.boottimeNs,
      monotonicAfterNs: clock.monotonicAfterNs,
      anchorFingerprint,
      physicalFingerprint: anchor.physicalFingerprint,
      fenceHeadSha256: linuxSuccessorEvidenceDigest(excerpt),
      daemon: {
        unit: `gjc-remote-daemon@${installation.serviceKey}.service`,
        invocationId: sample.manager.InvocationID,
        pid: sample.process.pid,
        startTicks: sample.process.startTicks,
        cgroup: sample.manager.ControlGroup,
      },
    };
    const g1RecordBytes = canonicalJsonBytes(g1Record, RECORD_LIMITS);
    const proposedG1RecordSha256 = linuxSuccessorEvidenceDigest(g1Record);

    const journalStatus = inspectLinuxSuccessorJournal(documentBytes, retainedBytes);
    requireValue(journalStatus.scope === 'offline-consistency' && journalStatus.generation === 1 &&
      journalStatus.floor === 15 && journalStatus.pending === false && journalStatus.removed === false);
    // This checks only the proposed record's shape and relation to the observed
    // G1 fence. The observer, not this command, seals the chain and retains its
    // head independently; this locally calculated digest is not a head pin.
    const evidenceStatus = verifyLinuxSuccessorEvidence({
      records: [sample, excerpt, g1Record],
      headSha256: proposedG1RecordSha256,
      journal: { document: documentBytes, retained: retainedBytes },
      checkpoint: null,
      recoveryDelegationSha256: null,
    });
    requireValue(evidenceStatus.consistent === true && evidenceStatus.epochs === 1 && evidenceStatus.samples === 1 &&
      evidenceStatus.stops === 0 && evidenceStatus.retirements === 0);

    return {
      anchorFingerprint,
      physicalFingerprint: anchor.physicalFingerprint,
      proposedG1RecordSha256,
      anchorBytes: canonicalJsonBytes(anchor, JOURNAL_LIMITS),
      documentBytes,
      retainedBytes,
      g1RecordBytes,
      assurance: 'offline-consistency-only',
      externalLimits: Object.freeze({
        machineIdentityAuthenticated: false,
        samplerUidAndPreG1LifetimeAuthenticated: false,
        startupWitnessIndependentlyAuthenticated: false,
        g1MarkerObserverSealed: false,
        sampleChainHeadIndependentlyRetained: false,
        guestReadPerformed: false,
        serviceControlWrites: 0,
        signaturesAuthenticated: false,
        independentPinRetentionRequired: true,
      }),
    };
  } catch {
    invalid();
  }
}

function parseArguments(argv) {
  const names = Object.freeze({
    '--snapshot': 'snapshotPath',
    '--sample': 'samplePath',
    '--excerpt': 'excerptPath',
    '--startup-witness': 'startupWitnessPath',
    '--startup-witness-sha256': 'startupWitnessSha256',
    '--machine-id': 'machineId',
    '--boot-id': 'bootId',
    '--collector-sha256': 'collectorSha256',
    '--g1-monotonic-ns': 'monotonicNs',
    '--g1-boottime-ns': 'boottimeNs',
    '--g1-monotonic-after-ns': 'monotonicAfterNs',
  });
  if (!Array.isArray(argv) || !argv.every(value => typeof value === 'string') || argv.length !== Object.keys(names).length * 2) {
    throw new Error('LINUX_SUCCESSOR_ANCHOR_USAGE');
  }
  const parsed = {};
  for (let index = 0; index < argv.length; index += 2) {
    const name = names[argv[index]], value = argv[index + 1];
    if (name === undefined || Object.hasOwn(parsed, name) || !value || value.startsWith('--') || /[\x00-\x1f]/.test(value)) {
      throw new Error('LINUX_SUCCESSOR_ANCHOR_USAGE');
    }
    parsed[name] = value;
  }
  for (const key of ['snapshotPath', 'samplePath', 'excerptPath', 'startupWitnessPath']) parsed[key] = resolve(parsed[key]);
  return parsed;
}

async function stablePrivateRead(path, maximum) {
  if (!isAbsolute(path) || path.includes('\0')) invalid();
  const named = await lstat(path, { bigint: true });
  requireValue(named.isFile() && named.uid === 1000n && named.nlink === 1n &&
    [0o400n, 0o600n].includes(named.mode & 0o7777n) && named.size > 0n && named.size <= BigInt(maximum));
  const handle = await open(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK);
  try {
    const opened = await handle.stat({ bigint: true });
    requireValue(opened.isFile() && opened.dev === named.dev && opened.ino === named.ino && opened.uid === named.uid &&
      opened.nlink === named.nlink && opened.mode === named.mode && opened.size === named.size &&
      opened.mtimeNs === named.mtimeNs && opened.ctimeNs === named.ctimeNs);
    const result = Buffer.alloc(Number(opened.size));
    let offset = 0;
    while (offset < result.length) {
      const { bytesRead } = await handle.read(result, offset, result.length - offset, offset);
      requireValue(bytesRead > 0);
      offset += bytesRead;
    }
    const probe = Buffer.alloc(1);
    const extra = await handle.read(probe, 0, 1, offset);
    requireValue(extra.bytesRead === 0);
    const after = await handle.stat({ bigint: true });
    requireValue(after.dev === opened.dev && after.ino === opened.ino && after.uid === opened.uid &&
      after.nlink === opened.nlink && after.mode === opened.mode && after.size === opened.size &&
      after.mtimeNs === opened.mtimeNs && after.ctimeNs === opened.ctimeNs);
    return result;
  } finally {
    await handle.close();
  }
}

/** Linux x64 UID-1000 command entrypoint. Inputs are read O_RDONLY. One
 * canonical output bundle is returned for a single stdout write; saving or
 * independently retaining any contained pin is the receiver's responsibility. */
export async function runLinuxSuccessorAnchor(argv) {
  const args = parseArguments(argv);
  requireLinuxUid1000();
  const snapshotBytes = await stablePrivateRead(args.snapshotPath, JSON_LIMITS.maxBytes);
  const startupWitnessBytes = await stablePrivateRead(args.startupWitnessPath, RECORD_LIMITS.maxBytes);
  const sampleBytes = await stablePrivateRead(args.samplePath, RECORD_LIMITS.maxBytes);
  const excerptBytes = await stablePrivateRead(args.excerptPath, RECORD_LIMITS.maxBytes);
  const result = collectLinuxSuccessorAnchor({
    expected: { machineId: args.machineId, bootId: args.bootId, collectorSha256: args.collectorSha256,
      startupWitnessSha256: args.startupWitnessSha256 },
    snapshotBytes,
    startupWitnessBytes,
    sampleBytes,
    excerptBytes,
    g1Clock: { monotonicNs: args.monotonicNs, boottimeNs: args.boottimeNs,
      monotonicAfterNs: args.monotonicAfterNs },
  });
  const bundle = {
    schemaVersion: 1,
    kind: 'gjc-linux-successor-anchor-collection',
    status: 'assembled',
    scope: result.assurance,
    anchorFingerprint: result.anchorFingerprint,
    physicalFingerprint: result.physicalFingerprint,
    proposedG1RecordSha256: result.proposedG1RecordSha256,
    serviceControlWrites: 0,
    artifacts: {
      anchor: { sha256: sha256Bytes(result.anchorBytes), bytesBase64: result.anchorBytes.toString('base64') },
      document: { sha256: sha256Bytes(result.documentBytes), bytesBase64: result.documentBytes.toString('base64') },
      retained: { sha256: sha256Bytes(result.retainedBytes), bytesBase64: result.retainedBytes.toString('base64') },
      g1: { sha256: sha256Bytes(result.g1RecordBytes), bytesBase64: result.g1RecordBytes.toString('base64') },
    },
    externalLimits: result.externalLimits,
  };
  return canonicalJsonBytes(bundle, BUNDLE_LIMITS);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const result = await runLinuxSuccessorAnchor(process.argv.slice(2));
    process.stdout.write(result);
  } catch (error) {
    const code = error?.message === 'LINUX_SUCCESSOR_ANCHOR_USAGE'
      ? 'LINUX_SUCCESSOR_ANCHOR_USAGE' : 'LINUX_SUCCESSOR_ANCHOR_INVALID';
    process.stderr.write(`${JSON.stringify({ schemaVersion: 1, kind: 'gjc-linux-successor-anchor-refusal', code, serviceControlWrites: 0 })}\n`);
    process.exitCode = code === 'LINUX_SUCCESSOR_ANCHOR_USAGE' ? 64 : 2;
  }
}
