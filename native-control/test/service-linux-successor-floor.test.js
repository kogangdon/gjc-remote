// Guest-runnable without root or systemd. The focused state-transition tests use
// an in-memory session fake; the 35/38 integration cases use the real Linux
// successor session over the fake native boundary and the production journal
// generators. Nothing here touches /opt/gjc-remote or /var/lib/gjc-remote.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { canonicalJsonBytes, canonicalJsonHash, parseCanonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import {
  buildServiceArtifactBinding,
  buildServiceCandidateProof,
  buildServiceFloorHistoryIntent,
  buildServiceFloorHistoryState,
  buildServiceFloorWitness,
  buildServiceFinalProof,
  buildServiceManifest,
  buildServiceReferenceRecord,
  buildServiceReferenceSlot,
  buildServiceResourceProof,
  buildServiceJournalHead,
  buildServiceOldProof,
  buildServicePlatformState,
  buildServiceSequenceFloor,
  buildServiceTransaction,
  buildServiceTransitionProof,
  serviceNativeIdentityFingerprint,
} from '@gjc-remote/shared/service-lifecycle-envelope';
import { after } from 'node:test';
import { firstInstallReportFixture } from '../test-fixtures/successor-floor.mjs';
import { createSuccessorFloorSession } from '../test-fixtures/successor-floor-session.mjs';
import { createSuccessorFloorUnitSeam, createSuccessorLeaseProof } from '../test-fixtures/successor-lease-proof.mjs';
import { createSuccessorLeaseTrustFixture } from '../test-fixtures/successor-lease-trust.mjs';
import { successorJournalFloorInput } from '../../scripts/test-fixtures/linux-successor-journal.mjs';

const floorUnit = createSuccessorFloorUnitSeam();
const { commitLinuxSuccessorFloor, reserveLinuxSuccessorFloor } = floorUnit;

const reportFixture35 = await firstInstallReportFixture({ after });
const reportFixture38 = await firstInstallReportFixture({ after }, { createEnablementDirectory: true });
const reportSnapshot35 = reportFixture35.documents['protected-running.json'].before;
const reportSnapshot38 = reportFixture38.documents['protected-running.json'].before;
const reportJournal35 = reportSnapshot35.journalEntries.map((entry) => entry.value);
const reportJournal38 = reportSnapshot38.journalEntries.map((entry) => entry.value);
const reportFloorInput = (fixture, stage) => successorJournalFloorInput(
  fixture.documents['protected-running.json'].before, fixture.candidate, stage);
const reportReserveInput35 = reportFloorInput(reportFixture35, 'reserve');
const reportCommitInput35 = reportFloorInput(reportFixture35, 'commit');
const reportReserveInput38 = reportFloorInput(reportFixture38, 'reserve');
const reportCommitInput38 = reportFloorInput(reportFixture38, 'commit');
const reportReserveSuffix35 = parseCanonicalJsonBytes(reportReserveInput35.documentBytes).entries;
const reportCommitSuffix35 = parseCanonicalJsonBytes(reportCommitInput35.documentBytes).entries;
const reportReserveSuffix38 = parseCanonicalJsonBytes(reportReserveInput38.documentBytes).entries;
const reportCommitSuffix38 = parseCanonicalJsonBytes(reportCommitInput38.documentBytes).entries;
const report35Records = reportSnapshot35.records;
const report38Records = reportSnapshot38.records;
const report35G1End = reportJournal35.at(-1);
const reportPublication = reportCommitSuffix35[6].evidence;
const reportPrepared = reportReserveSuffix35[0];
const reportG1Publication = reportJournal35.find((entry) => entry.phase === 'publication-observed').publicationEvidence;

const sha = (value) => createHash('sha256').update(value).digest('hex');
const bytesOf = (value) => canonicalJsonBytes(value);
const jsonHash = (value) => canonicalJsonHash(value);
const SEC = '1'.repeat(64);
const SCOPE = 'application:linux:x64';
const COMMITTED_SEQUENCE = 15;
const KEY = report35G1End.serviceKey;
const ROOT = report35Records.registration.value.rootBinding.bindingFingerprint;
const REGISTRATION = report35Records.registration.value.registrationFingerprint;
const MANIFEST_A = report35Records.manifest.value.applicationManifestFingerprint;
const MANIFEST_B = reportPrepared.plan.candidate.applicationManifestFingerprint;
const G1_RELEASE_TREE = reportJournal35[0].candidate.releaseTreeFingerprint;
const G1_AFTER_RESOURCE = report35Records.resource.value.platformResourceFingerprint;
const G1_ROLES = reportFixture35.candidate.subjects.roles;
const G1_CONFIGURATION = reportFixture35.candidate.subjects.configuration;
const G1_DESTINATION = reportG1Publication.destinationRootIdentity;
const G1_TEMPLATE = report35Records.references.value.current.artifacts[1];
function g1ApplicationBinding(manifestFingerprint = MANIFEST_A, treeFingerprint = G1_RELEASE_TREE) {
  return buildServiceArtifactBinding({ artifactKind: 'application', rootKind: 'releases',
    artifactFingerprint: sha('G1 archive'), manifestFingerprint, treeFingerprint,
    directoryIdentity: G1_DESTINATION,
    directoryIdentityFingerprint: serviceNativeIdentityFingerprint(G1_DESTINATION, 'linux', 'service-release-directory') }, 'linux');
}
const BINDING_A = report35Records.references.value.current.artifacts[0].bindingFingerprint;
const successorReleaseTree = reportPrepared.plan.candidate.releaseTreeFingerprint;
const successorDirectoryIdentity = reportPublication.directoryIdentity;
const SUCCESSOR_PUBLICATION = reportPublication;
const BINDING_B = SUCCESSOR_PUBLICATION.bindingFingerprint;
function g1CurrentRecords(journal) {
  if (jsonHash(journal) === jsonHash(reportJournal35)) {
    return { manifest: report35Records.manifest.value, resource: report35Records.resource.value,
      references: report35Records.references.value };
  }
  if (jsonHash(journal) === jsonHash(reportJournal38)) {
    return { manifest: report38Records.manifest.value, resource: report38Records.resource.value,
      references: report38Records.references.value };
  }
  const committed = journal.at(-1);
  const application = g1ApplicationBinding(committed.candidate.applicationManifestFingerprint,
    committed.candidate.releaseTreeFingerprint);
  const configurationFingerprint = jsonHash(G1_CONFIGURATION);
  const rolesFingerprint = jsonHash(G1_ROLES);
  const resource = buildServiceResourceProof({ component: 'daemon', serviceKey: committed.serviceKey,
    platform: 'linux', architecture: 'x64', operation: 'install', serviceGeneration: 1,
    applicationManifestFingerprint: committed.candidate.applicationManifestFingerprint, shawlManifestFingerprint: null,
    configurationFingerprint, rolesFingerprint, transactionId: committed.transactionId,
    transactionNonce: committed.transactionNonce, predecessorResourceProof: null,
    platformResourceFingerprint: G1_AFTER_RESOURCE, platformState: buildServicePlatformState('linux', 'final') });
  const manifest = buildServiceManifest({ component: 'daemon', serviceKey: committed.serviceKey,
    platform: 'linux', architecture: 'x64', serviceGeneration: 1,
    applicationManifestFingerprint: committed.candidate.applicationManifestFingerprint, shawlManifestFingerprint: null,
    predecessorManifestFingerprint: null, configuration: G1_CONFIGURATION, configurationFingerprint,
    roles: G1_ROLES, rolesFingerprint, resourceProof: resource.resourceProof,
    platformState: buildServicePlatformState('linux', 'final') });
  const slot = buildServiceReferenceSlot({ serviceGeneration: 1, transactionId: committed.transactionId,
    transactionNonce: committed.transactionNonce, artifacts: [application, G1_TEMPLATE] }, { platform: 'linux', component: 'daemon' });
  const references = buildServiceReferenceRecord({ serviceKey: committed.serviceKey, component: 'daemon',
    platform: 'linux', architecture: 'x64', serviceGeneration: 1, current: slot, previous: null, provisional: null });
  return { manifest, resource, references, application };
}

function reportFixtureForJournal(journal) {
  if (jsonHash(journal) === jsonHash(reportJournal35)) return reportFixture35;
  if (jsonHash(journal) === jsonHash(reportJournal38)) return reportFixture38;
  return null;
}
function syntheticG1JournalTransactions({ transactionId = 'tx-first', transactionNonce = '1'.repeat(32),
  releaseSequence = COMMITTED_SEQUENCE, manifestFingerprint = MANIFEST_A, extraActivation = false } = {}) {
  const old = buildServiceOldProof({ disposition: 'absent', manifestFingerprint: null, resourceProof: null,
    applicationManifestFingerprint: null, shawlManifestFingerprint: null, serviceGeneration: 0,
    activation: 'disabled-not-startable' }, 'linux');
  const candidate = buildServiceCandidateProof({ disposition: 'release', applicationManifestFingerprint: manifestFingerprint,
    shawlManifestFingerprint: null, releaseSequence, releaseTreeFingerprint: G1_RELEASE_TREE,
    compatibilityFingerprint: sha('G1 compatibility') }, 'linux');
  const current = g1CurrentRecords([{ serviceKey: KEY, transactionId, transactionNonce, candidate }]);
  const final = buildServiceFinalProof({ disposition: 'stable', manifestFingerprint: current.manifest.manifestFingerprint,
    resourceProof: current.resource.resourceProof, applicationManifestFingerprint: manifestFingerprint,
    shawlManifestFingerprint: null, serviceGeneration: 1, activation: 'enabled' }, 'linux');
  const transition = buildServiceTransitionProof({ oldFingerprint: old.oldFingerprint,
    candidateFingerprint: candidate.candidateFingerprint, expectedBeforeResourceFingerprint: null,
    expectedAfterResourceFingerprint: G1_AFTER_RESOURCE, platformResourceFingerprint: sha('G1 platform resource'),
    platformState: buildServicePlatformState('linux', 'trial') }, 'linux');
  const identity = (profile, inode, mode, owner = 'uid:0') => ({ profile, kind: 'linux-service-object-v1',
    device: '1', inode: String(inode), mode, owner, securitySha256: SEC });
  const publicationEvidence = {
    scratchIdentity: identity('service-staging-directory', 201, 0o040700),
    sourceIdentity: identity('service-release-directory', 202, 0o40550),
    destinationRootIdentity: G1_DESTINATION,
    layoutSha256: sha('G1 publication layout'), archiveSha256: sha('G1 archive'),
    floorFingerprint: sha('G1 publication floor'), expectedAbsent: true,
  };
  const phases = [
    ['prepared', 'none'], ['sequence-reserved', 'observed'], ['publication-intent', 'intent'],
    ['publication-observed', 'observed'], ['release-published', 'observed'],
    ...Array.from({ length: 4 }, () => [['transition-marker-intent', 'intent'],
      ['transition-marker-intent', 'action'], ['transition-marker-intent', 'observed']]).flat(),
    ['trial-start-intent', 'intent'], ['trial-start-intent', 'action'], ['trial-start-observed', 'observed'],
    ['starting', 'intent'], ['startup-observed', 'observed'],
    ...Array.from({ length: 4 }, () => [['activation-observed', 'intent'],
      ['activation-observed', 'action'], ['activation-observed', 'observed']]).flat(),
    ...(extraActivation ? [['activation-observed', 'intent'], ['activation-observed', 'action'],
      ['activation-observed', 'observed']] : []),
    ['committed', 'observed'],
  ];
  const transactions = [];
  for (const [phase, substep] of phases) {
    const previous = transactions.at(-1);
    transactions.push(buildServiceTransaction({ schemaVersion: 3, evidenceProfile: 'linux-package-v3',
      publicationEvidence: phase === 'publication-intent' || phase === 'publication-observed' ? publicationEvidence : null,
      transactionId, transactionNonce, operation: 'install', component: 'daemon', serviceKey: KEY,
      platform: 'linux', architecture: 'x64', serviceGeneration: 1, old, candidate, transition, final,
      phase, substep, previousJournalFingerprint: previous?.transactionFingerprint ?? null }));
  }
  return transactions;
}
function g1JournalTransactions(options = {}) {
  if (Object.keys(options).length === 0 || Object.keys(options).length === 1 && Object.hasOwn(options, 'extraActivation')) {
    return structuredClone(options.extraActivation ? reportJournal38 : reportJournal35);
  }
  return syntheticG1JournalTransactions(options);
}
const [G1_PREPARED, G1_SEQUENCE_RESERVED] = reportJournal35;
const G1_RESERVE = { transactionId: G1_PREPARED.transactionId, transactionNonce: G1_PREPARED.transactionNonce,
  transactionFingerprint: G1_PREPARED.transactionFingerprint };
const G1_COMMIT = { transactionId: G1_SEQUENCE_RESERVED.transactionId, transactionNonce: G1_SEQUENCE_RESERVED.transactionNonce,
  transactionFingerprint: G1_SEQUENCE_RESERVED.transactionFingerprint };
const CANDIDATE = { applicationManifestFingerprint: MANIFEST_B, releaseSequence: 16 };
const PUBLICATION = { bindingFingerprint: BINDING_B, manifestFingerprint: MANIFEST_B };
function successorJournalTransactions(stage, g1 = g1JournalTransactions(), options = {}) {
  const report = jsonHash(g1) === jsonHash(reportJournal38) ? reportFixture38
    : jsonHash(g1) === jsonHash(reportJournal35) ? reportFixture35 : null;
  if (report !== null && Object.keys(options).length === 0) {
    return parseCanonicalJsonBytes(reportFloorInput(report, stage).documentBytes).entries;
  }
  const committed = g1.at(-1);
  const current = g1CurrentRecords(g1);
  const g1Final = { ...committed.final };
  delete g1Final.finalFingerprint;
  const old = buildServiceOldProof(g1Final, 'linux');
  const candidate = buildServiceCandidateProof({ ...g1[0].candidate,
    applicationManifestFingerprint: MANIFEST_B, releaseSequence: 16,
    releaseTreeFingerprint: successorReleaseTree }, 'linux');
  const beforeResource = current.resource.platformResourceFingerprint;
  const afterResource = sha('successor final resource');
  const nextResource = buildServiceResourceProof({ component: 'daemon', serviceKey: KEY, platform: 'linux', architecture: 'x64',
    operation: 'update', serviceGeneration: 2, applicationManifestFingerprint: candidate.applicationManifestFingerprint,
    shawlManifestFingerprint: null, configurationFingerprint: current.manifest.configurationFingerprint,
    rolesFingerprint: current.manifest.rolesFingerprint, platformState: current.manifest.platformState,
    transactionId: 'tx-update', transactionNonce: '2'.repeat(32), predecessorResourceProof: old.resourceProof,
    platformResourceFingerprint: afterResource });
  const nextManifest = buildServiceManifest({ component: 'daemon', serviceKey: KEY, platform: 'linux', architecture: 'x64',
    serviceGeneration: 2, applicationManifestFingerprint: candidate.applicationManifestFingerprint,
    shawlManifestFingerprint: null, predecessorManifestFingerprint: old.manifestFingerprint,
    configuration: current.manifest.configuration, configurationFingerprint: current.manifest.configurationFingerprint,
    roles: current.manifest.roles, rolesFingerprint: current.manifest.rolesFingerprint,
    resourceProof: nextResource.resourceProof, platformState: current.manifest.platformState });
  const final = buildServiceFinalProof({ disposition: 'stable', manifestFingerprint: nextManifest.manifestFingerprint,
    resourceProof: nextResource.resourceProof, applicationManifestFingerprint: candidate.applicationManifestFingerprint,
    shawlManifestFingerprint: null, serviceGeneration: 2, activation: 'enabled' }, 'linux');
  const plan = { old, candidate, final, beforeResource,
    suppressedOld: committed.transition.platformResourceFingerprint, suppressedCandidate: sha('successor trial resource'),
    afterResource, authorityFingerprint: sha('successor authority'), ...options.planPatch };
  const publication = options.publication ?? SUCCESSOR_PUBLICATION;
  const references = { current: { generation: 1, transactionId: committed.transactionId,
    transactionNonce: committed.transactionNonce, bindingFingerprint: BINDING_A }, previous: null, provisional: null,
    ...options.referencesPatch };
  const steps = [
    ['prepared', 'none'], ['reserve', 'intent'], ['reserve', 'action'], ['reserve', 'observed'],
    ['publish-release', 'intent'], ['publish-release', 'action'], ['publish-release', 'observed'],
    ['commit-floor', 'intent'], ['commit-floor', 'action'], ['commit-floor', 'observed'],
  ].slice(0, stage === 'reserve' ? 3 : 9);
  const entries = [];
  for (const [ordinal, [action, substep]] of steps.entries()) {
    const body = { schemaVersion: 4, kind: 'service-lifecycle-transaction', profile: 'linux-daemon-successor-v1',
      serviceKey: KEY, serviceGeneration: 2, operation: 'update', transactionId: 'tx-update',
      transactionNonce: '2'.repeat(32), anchorFingerprint: sha('successor anchor'), plan, ordinal, action, substep,
      evidence: substep === 'observed'
        ? action === 'publish-release' ? publication
          : action === 'reserve' ? options.reserveEvidence ?? jsonHash({ previousFloor: options.previousFloorFingerprint ?? G1_COMMITTED_FLOOR_FINGERPRINT,
            transaction: entries[0].transactionFingerprint, candidate: plan.candidate.candidateFingerprint, sequence: 16 })
            : action === 'commit-floor' ? jsonHash({ reservation: entries[3].evidence,
              binding: publication.bindingFingerprint, sequence: 16 })
              : { observation: sha(`successor:${action}`) }
        : null,
      floor: COMMITTED_SEQUENCE, references, tombstoneFingerprint: null,
      previousJournalFingerprint: entries.at(-1)?.transactionFingerprint ?? committed.transactionFingerprint };
    entries.push({ ...body, transactionFingerprint: jsonHash(body) });
  }
  return entries;
}
const UPDATE_RESERVE = { transactionId: reportReserveSuffix35[0].transactionId,
  transactionNonce: reportReserveSuffix35[0].transactionNonce, transactionFingerprint: reportReserveSuffix35[0].transactionFingerprint };
const pad = (revision) => String(revision).padStart(16, '0');
const nameOf = (revision, action, tx) =>
  `application-linux-x64-r${pad(revision)}-${action ? `${action}-${tx.transactionFingerprint}-${KEY}` : 'bootstrap'}`;

// --- stock record formulas, transcribed from service-store.js #applyFloor ------------------------

function revisionRecords({ previous, action, tx, fields, identity }) {
  const revision = previous.state.revision + 1;
  const historyEntryIdentityFingerprint = serviceNativeIdentityFingerprint(identity, 'linux', 'service-control-directory');
  const edge = { scope: SCOPE, revision, historyEntryIdentityFingerprint,
    previousHistoryStateFingerprint: previous.state.stateFingerprint };
  const floor = buildServiceSequenceFloor({ ...edge, ...fields });
  const witnessBase = { ...edge, platform: 'linux', architecture: 'x64', rootBindingFingerprint: ROOT };
  const transaction = { component: 'daemon', serviceKey: KEY, transactionId: tx.transactionId,
    transactionNonce: tx.transactionNonce, transactionFingerprint: tx.transactionFingerprint };
  const intendedWitness = buildServiceFloorWitness({ ...witnessBase, state: 'intent', action, ...transaction,
    currentFloorFingerprint: previous.floor.floorFingerprint, intendedFloorFingerprint: floor.floorFingerprint });
  const stableWitness = buildServiceFloorWitness({ ...witnessBase, state: 'stable', action: null, component: null,
    serviceKey: null, transactionId: null, transactionNonce: null, transactionFingerprint: null,
    currentFloorFingerprint: floor.floorFingerprint, intendedFloorFingerprint: null });
  const context = { scope: SCOPE, platform: 'linux', architecture: 'x64', rootBindingFingerprint: ROOT,
    registrationFingerprint: REGISTRATION, revision, action, ...transaction, historyEntryIdentity: identity,
    historyEntryIdentityFingerprint, previousHistoryStateFingerprint: previous.state.stateFingerprint };
  const intent = buildServiceFloorHistoryIntent({ ...context,
    previousFloorFingerprint: previous.floor.floorFingerprint, previousWitnessFingerprint: previous.witness.witnessFingerprint,
    previousFloorRecordSha256: jsonHash(previous.floor), previousWitnessRecordSha256: jsonHash(previous.witness),
    previousFloorFileFacts: previous.floorFacts, previousWitnessFileFacts: previous.witnessFacts,
    intendedFloor: floor, intendedWitness, stableWitness });
  const stateFor = (floorFacts, witnessFacts) => buildServiceFloorHistoryState({ ...context,
    intentFingerprint: intent.intentFingerprint, floorFingerprint: floor.floorFingerprint,
    witnessFingerprint: stableWitness.witnessFingerprint, floorRecordSha256: jsonHash(floor),
    witnessRecordSha256: jsonHash(stableWitness), floorFileFacts: floorFacts, witnessFileFacts: witnessFacts });
  return { floor, intendedWitness, stableWitness, intent, stateFor };
}

function reserveFields(head, tx, sequence, manifest) {
  const floor = head.floor;
  return { highestReservedSequence: sequence, highestReservedManifestFingerprint: manifest,
    committedSequence: floor.committedSequence, committedManifestFingerprint: floor.committedManifestFingerprint,
    committedPublicationFingerprint: floor.committedPublicationFingerprint, committedTransactionId: floor.committedTransactionId,
    committedTransactionNonce: floor.committedTransactionNonce, committedTransactionFingerprint: floor.committedTransactionFingerprint,
    activeReservation: { component: 'daemon', serviceKey: KEY, transactionId: tx.transactionId,
      transactionNonce: tx.transactionNonce, transactionFingerprint: tx.transactionFingerprint, sequence, manifestFingerprint: manifest } };
}

function commitFields(head, tx, binding) {
  const active = head.floor.activeReservation;
  return { highestReservedSequence: head.floor.highestReservedSequence,
    highestReservedManifestFingerprint: head.floor.highestReservedManifestFingerprint,
    committedSequence: active.sequence, committedManifestFingerprint: active.manifestFingerprint,
    committedPublicationFingerprint: binding, committedTransactionId: tx.transactionId,
    committedTransactionNonce: tx.transactionNonce, committedTransactionFingerprint: tx.transactionFingerprint,
    activeReservation: null };
}

// --- in-memory CONTROL session ------------------------------------------------------------------

function makeWorld() {
  let counter = 100;
  const world = { files: new Map(), records: new Map(), dirs: new Map(), log: [], mutations: 0, fault: null, lie: null, beforeMutation: null,
    head: null, bindings: { rootBindingFingerprint: ROOT, registrationFingerprint: REGISTRATION } };
  world.facts = (bytes, owner = 'uid:1000') => ({ kind: 'linux-file-v1', device: '1', inode: String(counter++),
    size: bytes.length, sha256: sha(bytes), mode: 0o100660, owner, securitySha256: SEC });
  world.identity = () => ({ profile: 'service-control-directory', kind: 'linux-service-object-v1', device: '1',
    inode: String(counter++), mode: 0o40770, owner: 'uid:1000', securitySha256: SEC });
  world.put = (name, bytes) => { const entry = { bytes: Buffer.from(bytes), facts: world.facts(bytes) }; world.files.set(name, entry); return entry; };
  world.putFile = (dir, file, bytes) => { const entry = { bytes: Buffer.from(bytes), facts: world.facts(bytes) }; dir.files.set(file, entry); return entry; };
  world.addDirectory = (name) => { const dir = { identity: world.identity(), files: new Map() }; world.dirs.set(name, dir); return dir; };
  world.loadReportSnapshot = (snapshot) => {
    world.files.clear();
    world.records.clear();
    world.dirs.clear();
    const registration = snapshot.records.registration.value;
    world.bindings = { rootBindingFingerprint: registration.rootBinding.bindingFingerprint,
      registrationFingerprint: registration.registrationFingerprint };
    for (const entry of snapshot.history.entries) {
      const name = entry.path.slice(entry.path.lastIndexOf('/') + 1);
      const directory = { identity: structuredClone(entry.identity), files: new Map() };
      for (const file of ['intent', 'state']) {
        const record = entry[file];
        if (record !== undefined) directory.files.set(`${file}.json`, { bytes: bytesOf(record.value), facts: structuredClone(record.facts) });
      }
      world.dirs.set(name, directory);
    }
    for (const [name, record] of [['floor', snapshot.records.applicationFloor], ['floor-witness', snapshot.records.applicationWitness]]) {
      world.files.set(name, { bytes: bytesOf(record.value), facts: structuredClone(record.facts) });
    }
    for (const [name, record] of [['manifest:current', snapshot.records.manifest], ['resource:current', snapshot.records.resource],
      ['references', snapshot.records.references]]) {
      world.records.set(name, { bytes: bytesOf(record.value), facts: structuredClone(record.facts) });
    }
    const newest = snapshot.history.entries.at(-1);
    const floor = snapshot.records.applicationFloor;
    const witness = snapshot.records.applicationWitness;
    world.head = { state: newest.state.value, floor: floor.value, witness: witness.value,
      floorFacts: floor.facts, witnessFacts: witness.facts };
  };
  world.setJournal = (transactions) => {
    const g1End = transactions.findIndex((entry) => entry.schemaVersion !== 3);
    const g1 = g1End < 0 ? transactions : transactions.slice(0, g1End);
    const report = reportFixtureForJournal(g1);
    const snapshot = report?.documents['protected-running.json'].before;
    const current = g1CurrentRecords(g1);
    world.records.clear();
    for (const [name, value] of [['manifest:current', current.manifest], ['resource:current', current.resource],
      ['references', current.references]]) {
      const bytes = bytesOf(value);
      const snapshotName = name === 'manifest:current' ? 'manifest' : name === 'resource:current' ? 'resource' : 'references';
      const recorded = snapshot?.records[snapshotName];
      world.records.set(name, { bytes, facts: recorded ? structuredClone(recorded.facts) : world.facts(bytes) });
    }
    const entries = transactions.map((value, index) => {
      const bytes = bytesOf(value);
      const recorded = snapshot?.journalEntries[index];
      return { sequence: index + 1, bytes, facts: recorded && index < g1.length
        ? structuredClone(recorded.facts) : world.facts(bytes) };
    });
    const latest = transactions.at(-1);
    const head = buildServiceJournalHead({ serviceKey: latest.serviceKey, component: 'daemon',
      platform: 'linux', architecture: 'x64', sequence: entries.length,
      serviceGeneration: latest.serviceGeneration, transactionId: latest.transactionId,
      transactionNonce: latest.transactionNonce, transactionFingerprint: latest.transactionFingerprint,
      previousJournalFingerprint: latest.previousJournalFingerprint });
    const bytes = bytesOf(head);
    world.journal = { head: { bytes, facts: world.facts(bytes) }, entries, pending: null };
    const fixture = report ?? reportFixture35;
    const stage = transactions.length - g1.length >= 9 ? 'commit' : 'reserve';
    const independent = reportFloorInput(fixture, stage);
    world.documentBytes = Buffer.from(independent.documentBytes);
    world.retainedBytes = Buffer.from(independent.retainedBytes);
  };

  world.bootstrap = () => {
    const identity = world.identity();
    const dir = { identity, files: new Map() };
    world.dirs.set(nameOf(0), dir);
    const idFp = serviceNativeIdentityFingerprint(identity, 'linux', 'service-control-directory');
    const base = { scope: SCOPE, revision: 0, historyEntryIdentityFingerprint: idFp, previousHistoryStateFingerprint: null };
    const floor = buildServiceSequenceFloor({ ...base, highestReservedSequence: 0, highestReservedManifestFingerprint: null,
      committedSequence: 0, committedManifestFingerprint: null, committedPublicationFingerprint: null,
      committedTransactionId: null, committedTransactionNonce: null, committedTransactionFingerprint: null, activeReservation: null });
    const witness = buildServiceFloorWitness({ ...base, platform: 'linux', architecture: 'x64', rootBindingFingerprint: ROOT,
      state: 'stable', action: null, component: null, serviceKey: null, currentFloorFingerprint: floor.floorFingerprint,
      intendedFloorFingerprint: null, transactionId: null, transactionNonce: null, transactionFingerprint: null });
    const floorEntry = world.put('floor', bytesOf(floor));
    const witnessEntry = world.put('floor-witness', bytesOf(witness));
    const state = buildServiceFloorHistoryState({ scope: SCOPE, platform: 'linux', architecture: 'x64', rootBindingFingerprint: ROOT,
      registrationFingerprint: REGISTRATION, revision: 0, action: null, component: null, serviceKey: null, transactionId: null,
      transactionNonce: null, transactionFingerprint: null, historyEntryIdentity: identity, historyEntryIdentityFingerprint: idFp,
      previousHistoryStateFingerprint: null, intentFingerprint: null, floorFingerprint: floor.floorFingerprint,
      witnessFingerprint: witness.witnessFingerprint, floorRecordSha256: jsonHash(floor), witnessRecordSha256: jsonHash(witness),
      floorFileFacts: floorEntry.facts, witnessFileFacts: witnessEntry.facts });
    world.putFile(dir, 'state.json', bytesOf(state));
    world.head = { state, floor, witness, floorFacts: floorEntry.facts, witnessFacts: witnessEntry.facts };
  };

  // Installs one revision the way the stock store leaves it.
  world.install = (action, tx, fieldsFor) => {
    const previous = world.head;
    const name = nameOf(previous.state.revision + 1, action, tx);
    const dir = world.addDirectory(name);
    const records = revisionRecords({ previous, action, tx, fields: fieldsFor(previous), identity: dir.identity });
    world.putFile(dir, 'intent.json', bytesOf(records.intent));
    const witnessEntry = world.put('floor-witness', bytesOf(records.stableWitness));
    const floorEntry = world.put('floor', bytesOf(records.floor));
    const state = records.stateFor(floorEntry.facts, witnessEntry.facts);
    world.putFile(dir, 'state.json', bytesOf(state));
    world.head = { state, floor: records.floor, witness: records.stableWitness, floorFacts: floorEntry.facts, witnessFacts: witnessEntry.facts };
    return name;
  };

  const clone = (entry) => ({ present: true, bytes: Buffer.from(entry.bytes), facts: structuredClone(entry.facts) });
  const read = (op, args, result) => {
    let final = world.pre ? world.pre(op, args, result, world.mutations) : result;
    if (world.lie && world.mutations >= 6) final = world.lie(op, args, final);
    return final;
  };
  function mutate(op, detail, apply) {
    world.mutations += 1;
    world.log.push({ op, ...detail, mutation: true });
    world.beforeMutation?.(world.mutations);
    const fault = world.fault;
    if (fault?.at === world.mutations) {
      if (fault.performed) apply();
      throw Object.assign(new Error('SESSION_FAULT'), { writes: fault.performed ? 1 : 0, ambiguous: fault.ambiguous ?? false });
    }
    const result = apply();
    world.afterMutation?.(world.mutations);
    return result;
  }
  const same = (left, right) => JSON.stringify(left) === JSON.stringify(right);
  const FLOOR_HISTORY = new RegExp(`^application-linux-x64-r[0-9]{16}-(bootstrap|(reserve|commit|abandon)-[0-9a-f]{64}-${KEY})$`);
  const issued = new Set();
  const issuedName = (name) => { if (!issued.has(name)) throw Object.assign(new Error('NOT_ISSUED'), { writes: 0 }); };
  const fileIdentity = (facts) => ({ profile: 'service-control-file', kind: 'linux-service-object-v1', device: facts.device,
    inode: facts.inode, mode: facts.mode, owner: facts.owner, securitySha256: facts.securitySha256 });
  world.session = {
    readJournal() {
      world.log.push({ op: 'readJournal' });
      const copyRecord = (record) => ({ bytes: Buffer.from(record.bytes), facts: structuredClone(record.facts) });
      const journal = { head: copyRecord(world.journal.head),
        entries: world.journal.entries.map((entry) => ({ sequence: entry.sequence, ...copyRecord(entry) })), pending: world.journal.pending };
      return read('readJournal', [], journal);
    },
    readFloorBindings() {
      world.log.push({ op: 'readFloorBindings' });
      return read('readFloorBindings', [], structuredClone(world.bindings));
    },
    readRecord(name) {
      world.log.push({ op: 'readRecord', name });
      const entry = world.records.get(name) ?? world.files.get(name);
      return read('readRecord', [name], entry ? clone(entry) : { present: false });
    },
    listFloorHistory() {
      world.log.push({ op: 'listFloorHistory' });
      const list = [...world.dirs].map(([name, dir]) => { issued.add(name); return { name, identity: structuredClone(dir.identity) }; });
      return read('listFloorHistory', [], list);
    },
    listFloorHistoryFiles(name) {
      world.log.push({ op: 'listFloorHistoryFiles', name });
      issuedName(name);
      const directory = world.dirs.get(name);
      const list = directory ? [...directory.files].map(([file, entry]) => ({ name: file, identity: fileIdentity(entry.facts) })) : [];
      return read('listFloorHistoryFiles', [name], list);
    },
    readFloorHistory(name, file) {
      world.log.push({ op: 'readFloorHistory', name, file });
      issuedName(name);
      const entry = world.dirs.get(name)?.files.get(file);
      return read('readFloorHistory', [name, file], entry ? clone(entry) : { present: false });
    },
    createFloorHistory(name) {
      return mutate('createFloorHistory', { name }, () => {
        if (!FLOOR_HISTORY.test(name)) throw Object.assign(new Error('NAME'), { writes: 0 });
        issued.add(name);
        if (world.dirs.has(name)) throw Object.assign(new Error('EXISTS'), { writes: 0 });
        world.addDirectory(name);
        return { writes: 1 };
      });
    },
    publishRecord(name, bytes, expected) {
      return mutate('publishRecord', { name, bytes: Buffer.from(bytes), expected,
        current: world.files.has(name) ? clone(world.files.get(name)) : null }, () => {
        const current = world.files.get(name);
        if (!current || !expected || !current.bytes.equals(expected.bytes) || !same(current.facts, expected.facts)) {
          throw Object.assign(new Error('CAS'), { writes: 0 });
        }
        return { facts: structuredClone(world.put(name, bytes).facts), writes: 1 };
      });
    },
    publishFloorHistory(name, file, bytes) {
      return mutate('publishFloorHistory', { name, file, bytes: Buffer.from(bytes) }, () => {
        issuedName(name);
        const dir = world.dirs.get(name);
        if (!dir || dir.files.has(file)) throw Object.assign(new Error('CREATE'), { writes: 0 });
        return { facts: structuredClone(world.putFile(dir, file, bytes).facts), writes: 1 };
      });
    },
  };
  world.reset = () => { world.log.length = 0; world.mutations = 0; };
  return world;
}

const G1_COMMITTED_FLOOR_FINGERPRINT = (() => {
  const world = makeWorld();
  world.bootstrap();
  world.install('reserve', G1_RESERVE, (head) => reserveFields(head, G1_RESERVE, 15, MANIFEST_A));
  world.install('commit', G1_COMMIT, (head) => commitFields(head, G1_COMMIT, BINDING_A));
  return world.head.floor.floorFingerprint;
})();
const UPDATE_COMMIT = { transactionId: reportCommitSuffix35[7].transactionId,
  transactionNonce: reportCommitSuffix35[7].transactionNonce, transactionFingerprint: reportCommitSuffix35[7].transactionFingerprint };

// A first install as the stock store leaves it: r0 bootstrap, r1 reserve, r2 commit.
function installed({ sequence = 15, journal = g1JournalTransactions(), suffix = successorJournalTransactions('reserve', journal) } = {}) {
  const report = reportFixtureForJournal(journal);
  if (report !== null && sequence === 15) {
    const world = makeWorld();
    world.loadReportSnapshot(report.documents['protected-running.json'].before);
    world.setJournal([...journal, ...suffix]);
    return world;
  }
  const world = makeWorld();
  world.bootstrap();
  world.install('reserve', G1_RESERVE, (head) => reserveFields(head, G1_RESERVE, sequence, MANIFEST_A));
  world.install('commit', G1_COMMIT, (head) => commitFields(head, G1_COMMIT, BINDING_A));
  world.setJournal([...journal, ...suffix]);
  return world;
}

function reserved(overrides = {}) {
  const journal = g1JournalTransactions();
  const world = installed({ journal });
  world.install('reserve', UPDATE_RESERVE, (head) => reserveFields(head, UPDATE_RESERVE, 16, MANIFEST_B));
  world.setJournal([...journal, ...successorJournalTransactions('commit', journal)]);
  Object.assign(world, overrides);
  return world;
}

function transactionOf(entry) {
  return { transactionId: entry.transactionId, transactionNonce: entry.transactionNonce,
    transactionFingerprint: entry.transactionFingerprint };
}

function reservedForSuffix(journal, suffix) {
  const world = installed({ journal, suffix: suffix.slice(0, 3) });
  const transaction = transactionOf(suffix[0]);
  world.install('reserve', transaction, (head) => reserveFields(head, transaction, 16, suffix[0].plan.candidate.applicationManifestFingerprint));
  world.setJournal([...journal, ...suffix]);
  return world;
}

const reserveInput = (world, extra = {}) => ({ session: world.session, transaction: UPDATE_RESERVE, candidate: CANDIDATE,
  documentBytes: world.documentBytes, retainedBytes: world.retainedBytes, ...extra });
const commitInput = (world, extra = {}) => {
  const entries = parseCanonicalJsonBytes(world.documentBytes).entries;
  const prepared = entries.find((entry) => entry.action === 'prepared') ?? entries[0];
  const reserveObserved = entries.find((entry) => entry.action === 'reserve' && entry.substep === 'observed');
  const publicationObserved = entries.find((entry) => entry.action === 'publish-release' && entry.substep === 'observed');
  const evidence = publicationObserved?.evidence ?? SUCCESSOR_PUBLICATION;
  const receipt = floorUnit.issueReceipt(world.session, {
    transactionId: prepared?.transactionId ?? UPDATE_COMMIT.transactionId,
    transactionNonce: prepared?.transactionNonce ?? UPDATE_COMMIT.transactionNonce,
    originalBindingFingerprint: prepared?.references?.current?.bindingFingerprint ?? BINDING_A,
    preparedFingerprint: prepared?.transactionFingerprint ?? UPDATE_COMMIT.transactionFingerprint,
    reserveObservedFingerprint: reserveObserved?.transactionFingerprint ?? sha('missing reserve observation'),
    publicationObservedFingerprint: publicationObserved?.transactionFingerprint ?? sha('missing publication observation'),
    artifactFingerprint: evidence.artifactFingerprint,
    bindingFingerprint: evidence.bindingFingerprint,
    manifestFingerprint: evidence.manifestFingerprint,
    treeFingerprint: evidence.treeFingerprint,
  });
  return { session: world.session, transaction: UPDATE_COMMIT, publication: PUBLICATION, receipt,
    documentBytes: world.documentBytes, retainedBytes: world.retainedBytes, ...extra };
};
const floorRefusedWithoutWrites = (error) => {
  assert.equal(error.code, 'SERVICE_LINUX_SUCCESSOR_FLOOR_REFUSED');
  assert.equal(error.writes, 0);
  assert.equal(error.ambiguous, false);
  return true;
};

// --- offline relations of scripts/linux-first-install-snapshot.mjs checkHistory (lines 88-190) -----------------
// Mirrored by hand because checkHistory is not exported: control file facts (owner, mode, size, digest),
// directory name suffix, per-record context, intent<->previous state links, floor/witness digests and
// facts, previous-state chaining, and live floor/witness equal to the newest state.
function assertSnapshotRelations(world, actions) {
  const names = [...world.dirs.keys()].sort();
  assert.equal(names.length, actions.length);
  const live = new Set();
  const distinct = ({ device, inode }) => { assert.ok(!live.has(`${device}:${inode}`)); live.add(`${device}:${inode}`); };
  const controlFile = (facts, value) => {
    const bytes = bytesOf(value);
    assert.equal(facts.owner, 'uid:1000');
    assert.equal(facts.mode, 0o100660);
    assert.equal(facts.size, bytes.length);
    assert.equal(facts.sha256, sha(bytes));
  };
  let previous = null;
  names.forEach((name, revision) => {
    const dir = world.dirs.get(name);
    const action = actions[revision];
    const state = JSON.parse(dir.files.get('state.json').bytes);
    controlFile(dir.files.get('state.json').facts, state);
    assert.equal(name, `application-linux-x64-r${pad(revision)}-${action ? `${action}-${state.transactionFingerprint}-${state.serviceKey}` : 'bootstrap'}`);
    assert.equal(dir.identity.owner, 'uid:1000');
    assert.equal(dir.identity.mode, 0o40770);
    distinct(dir.identity);
    distinct(dir.files.get('state.json').facts);
    assert.deepEqual(state.historyEntryIdentity, dir.identity);
    assert.equal(state.revision, revision);
    assert.equal(state.action, action);
    assert.equal(state.previousHistoryStateFingerprint, previous?.stateFingerprint ?? null);
    let floor;
    let witness;
    if (action === null) {
      assert.equal(dir.files.size, 1);
      floor = JSON.parse(world.files.get('floor').bytes); // only checked below for the newest revision
      floor = null;
    } else {
      const intent = JSON.parse(dir.files.get('intent.json').bytes);
      controlFile(dir.files.get('intent.json').facts, intent);
      distinct(dir.files.get('intent.json').facts);
      assert.deepEqual(intent.historyEntryIdentity, dir.identity);
      for (const key of ['revision', 'action', 'transactionId', 'transactionNonce', 'transactionFingerprint', 'serviceKey',
        'previousHistoryStateFingerprint']) assert.equal(intent[key], state[key]);
      assert.equal(state.intentFingerprint, intent.intentFingerprint);
      assert.equal(intent.previousFloorFingerprint, previous.floorFingerprint);
      assert.equal(intent.previousWitnessFingerprint, previous.witnessFingerprint);
      assert.equal(intent.previousFloorRecordSha256, previous.floorRecordSha256);
      assert.equal(intent.previousWitnessRecordSha256, previous.witnessRecordSha256);
      assert.deepEqual(intent.previousFloorFileFacts, previous.floorFileFacts);
      assert.deepEqual(intent.previousWitnessFileFacts, previous.witnessFileFacts);
      floor = intent.intendedFloor;
      witness = intent.stableWitness;
      assert.equal(state.floorFingerprint, floor.floorFingerprint);
      assert.equal(state.witnessFingerprint, witness.witnessFingerprint);
      controlFile(state.floorFileFacts, floor);
      controlFile(state.witnessFileFacts, witness);
      assert.ok(state.floorFileFacts.device !== state.witnessFileFacts.device || state.floorFileFacts.inode !== state.witnessFileFacts.inode);
    }
    if (revision === names.length - 1) {
      const liveFloor = JSON.parse(world.files.get('floor').bytes);
      const liveWitness = JSON.parse(world.files.get('floor-witness').bytes);
      assert.equal(liveFloor.floorFingerprint, state.floorFingerprint);
      assert.equal(liveWitness.witnessFingerprint, state.witnessFingerprint);
      assert.deepEqual(state.floorFileFacts, world.files.get('floor').facts);
      assert.deepEqual(state.witnessFileFacts, world.files.get('floor-witness').facts);
      controlFile(world.files.get('floor').facts, liveFloor);
      controlFile(world.files.get('floor-witness').facts, liveWitness);
      if (floor) {
        assert.deepEqual(liveFloor, floor);
        assert.deepEqual(liveWitness, witness);
      }
      distinct(world.files.get('floor').facts);
      distinct(world.files.get('floor-witness').facts);
    }
    previous = state;
  });
}

const liveFloor = (world) => JSON.parse(world.files.get('floor').bytes);
const liveWitness = (world) => JSON.parse(world.files.get('floor-witness').bytes);
const MUTATION_ORDER = ['createFloorHistory', 'publishFloorHistory:intent.json', 'publishRecord:floor-witness',
  'publishRecord:floor', 'publishRecord:floor-witness', 'publishFloorHistory:state.json'];
const mutationsOf = (world) => world.log.filter((entry) => entry.mutation)
  .map((entry) => entry.file ? `${entry.op}:${entry.file}` : entry.name && entry.op === 'publishRecord' ? `${entry.op}:${entry.name}` : entry.op);

function refused(call, { writes, ambiguous }) {
  assert.throws(call, (error) => {
    assert.equal(error.code, 'SERVICE_LINUX_SUCCESSOR_FLOOR_REFUSED');
    assert.equal(error.writes, writes);
    assert.equal(error.ambiguous, ambiguous);
    return true;
  });
}

function assertNoWrites(world, call) {
  refused(call, { writes: 0, ambiguous: false });
  assert.equal(mutationsOf(world).length, 0, 'a refusal before any write performs no mutating session call');
}

test('independent document and retained inputs are mandatory, owned and inspected before session access', () => {
  const world = installed();
  world.reset();
  assertNoWrites(world, () => reserveLinuxSuccessorFloor(reserveInput(world, { documentBytes: undefined })));
  assert.equal(world.log.length, 0);
  assertNoWrites(world, () => reserveLinuxSuccessorFloor(reserveInput(world, { retainedBytes: undefined })));
  assert.equal(world.log.length, 0);

  const wrongRetained = parseCanonicalJsonBytes(world.retainedBytes);
  wrongRetained.headFingerprint = sha('not the retained head');
  assertNoWrites(world, () => reserveLinuxSuccessorFloor(reserveInput(world, { retainedBytes: bytesOf(wrongRetained) })));
  assert.equal(world.log.length, 0);

  const shared = Buffer.from(new SharedArrayBuffer(world.documentBytes.length));
  shared.set(world.documentBytes);
  assertNoWrites(world, () => reserveLinuxSuccessorFloor(reserveInput(world, { documentBytes: shared })));
  assert.equal(world.log.length, 0);
});

test('a valid independent 38-entry report document cannot stand in for the actual 35-entry CONTROL journal', () => {
  const world = installed();
  world.reset();
  assertNoWrites(world, () => reserveLinuxSuccessorFloor(reserveInput(world, {
    documentBytes: reportReserveInput38.documentBytes, retainedBytes: reportReserveInput38.retainedBytes,
  })));
});

test('a different validly rehashed r2 intended floor is rejected before either r3 or r4 writes', () => {
  for (const [start, run] of [
    [() => installed(), (world) => reserveLinuxSuccessorFloor(reserveInput(world))],
    [() => reserved(), (world) => commitLinuxSuccessorFloor(commitInput(world))],
  ]) {
    const world = start();
    world.reset();
    const directory = world.dirs.get(nameOf(2, 'commit', G1_COMMIT));
    const previousIntent = JSON.parse(directory.files.get('intent.json').bytes);
    const previousState = JSON.parse(directory.files.get('state.json').bytes);
    const intendedFloor = buildServiceSequenceFloor({ ...previousIntent.intendedFloor,
      committedPublicationFingerprint: sha('different r2 publication'), floorFingerprint: null });
    const intendedWitness = buildServiceFloorWitness({ ...previousIntent.intendedWitness,
      intendedFloorFingerprint: intendedFloor.floorFingerprint, witnessFingerprint: null });
    const stableWitness = buildServiceFloorWitness({ ...previousIntent.stableWitness,
      currentFloorFingerprint: intendedFloor.floorFingerprint, witnessFingerprint: null });
    const intent = buildServiceFloorHistoryIntent({ ...previousIntent, intendedFloor, intendedWitness, stableWitness,
      intentFingerprint: null });
    const floor = world.put('floor', bytesOf(intendedFloor));
    const witness = world.put('floor-witness', bytesOf(stableWitness));
    const state = buildServiceFloorHistoryState({ ...previousState, intentFingerprint: intent.intentFingerprint,
      floorFingerprint: intendedFloor.floorFingerprint, witnessFingerprint: stableWitness.witnessFingerprint,
      floorRecordSha256: jsonHash(intendedFloor), witnessRecordSha256: jsonHash(stableWitness),
      floorFileFacts: floor.facts, witnessFileFacts: witness.facts, stateFingerprint: null });
    world.putFile(directory, 'intent.json', bytesOf(intent));
    world.putFile(directory, 'state.json', bytesOf(state));
    assertNoWrites(world, () => run(world));
  }
});

// --- tests --------------------------------------------------------------------------------------

test('the starting first-install state satisfies the offline snapshot history relations', () => {
  assertSnapshotRelations(installed(), [null, 'reserve', 'commit']);
  const world = installed();
  assert.equal(liveFloor(world).committedSequence, 15);
  assert.equal(liveFloor(world).activeReservation, null);
  assert.equal(liveFloor(world).revision, 2);
});

test('reserve writes revision r3 in the stock order and keeps the committed sequence', () => {
  const world = installed();
  const before = liveFloor(world);
  const priorFloor = world.files.get('floor');
  const priorWitness = world.files.get('floor-witness');
  const result = reserveLinuxSuccessorFloor(reserveInput(world));
  const floor = liveFloor(world);
  assert.equal(Object.isFrozen(result), true);
  assert.deepEqual(Object.keys(result).sort(), ['floorFingerprint', 'previousFloorFingerprint', 'revision', 'writes']);
  assert.equal(result.writes, 6);
  assert.equal(result.revision, 3);
  assert.equal(result.floorFingerprint, floor.floorFingerprint);
  assert.equal(result.previousFloorFingerprint, before.floorFingerprint);
  assert.equal(floor.committedSequence, 15);
  assert.equal(floor.committedManifestFingerprint, MANIFEST_A);
  assert.equal(floor.committedPublicationFingerprint, BINDING_A);
  assert.equal(floor.highestReservedSequence, 16);
  assert.equal(floor.highestReservedManifestFingerprint, MANIFEST_B);
  assert.deepEqual(floor.activeReservation, { component: 'daemon', serviceKey: KEY, transactionId: UPDATE_RESERVE.transactionId,
    transactionNonce: UPDATE_RESERVE.transactionNonce, transactionFingerprint: UPDATE_RESERVE.transactionFingerprint,
    sequence: 16, manifestFingerprint: MANIFEST_B });
  assert.equal(liveWitness(world).state, 'stable');
  assert.deepEqual(mutationsOf(world), MUTATION_ORDER);
  assert.ok([...world.dirs.keys()].includes(nameOf(3, 'reserve', UPDATE_RESERVE)));
  assertSnapshotRelations(world, [null, 'reserve', 'commit', 'reserve']);

  // Compare-and-set operands are exactly the bytes and facts just read or just written.
  const [intentWitness, floorWrite, stableWitness] = world.log.filter((entry) => entry.op === 'publishRecord');
  assert.ok(intentWitness.expected.bytes.equals(priorWitness.bytes));
  assert.deepEqual(intentWitness.expected.facts, priorWitness.facts);
  assert.ok(floorWrite.expected.bytes.equals(priorFloor.bytes));
  assert.deepEqual(floorWrite.expected.facts, priorFloor.facts);
  assert.ok(stableWitness.expected.bytes.equals(intentWitness.bytes));
  assert.deepEqual(Object.keys(intentWitness.expected).sort(), ['bytes', 'facts']);
  assert.equal(JSON.parse(intentWitness.bytes).state, 'intent');
  assert.equal(JSON.parse(stableWitness.bytes).state, 'stable');
  assert.equal(stableWitness.expected.facts.sha256, sha(intentWitness.bytes));
});

test('35-entry and 38-entry reports anchors authorize only their matching floor journal prefixes', () => {
  const world = installed({ journal: structuredClone(reportJournal38), suffix: structuredClone(reportReserveSuffix38) });
  const reserveTransaction = { transactionId: reportReserveSuffix38[0].transactionId,
    transactionNonce: reportReserveSuffix38[0].transactionNonce, transactionFingerprint: reportReserveSuffix38[0].transactionFingerprint };
  const candidate = { applicationManifestFingerprint: reportReserveSuffix38[0].plan.candidate.applicationManifestFingerprint,
    releaseSequence: reportReserveSuffix38[0].plan.candidate.releaseSequence };
  assert.equal(reserveLinuxSuccessorFloor(reserveInput(world, { transaction: reserveTransaction, candidate })).revision, 3);
  world.setJournal([...reportJournal38, ...reportCommitSuffix38]);
  const commitTransaction = { transactionId: reportCommitSuffix38[7].transactionId,
    transactionNonce: reportCommitSuffix38[7].transactionNonce, transactionFingerprint: reportCommitSuffix38[7].transactionFingerprint };
  const publication = { bindingFingerprint: reportCommitSuffix38[6].evidence.bindingFingerprint,
    manifestFingerprint: reportCommitSuffix38[6].evidence.manifestFingerprint };
  assert.equal(commitLinuxSuccessorFloor(commitInput(world, { transaction: commitTransaction, publication })).revision, 4);
});

test('native CONTROL sessions consume generated plan/append/head bytes for 35/38-entry r3 and r4', async (t) => {
  for (const [label, fixture, reserveDocument, commitDocument] of [
    ['35-entry', reportFixture35, reportReserveInput35, reportCommitInput35],
    ['38-entry', reportFixture38, reportReserveInput38, reportCommitInput38],
  ]) {
    await t.test(label, async () => {
      const snapshot = fixture.documents['protected-running.json'].before;
      const reserveSuffix = parseCanonicalJsonBytes(reserveDocument.documentBytes).entries;
      const reserveEntry = reserveSuffix[0];
      const reserveTransaction = transactionOf(reserveEntry);
      const candidate = { applicationManifestFingerprint: reserveEntry.plan.candidate.applicationManifestFingerprint,
        releaseSequence: reserveEntry.plan.candidate.releaseSequence };
      const commitSuffix = parseCanonicalJsonBytes(commitDocument.documentBytes).entries;
      const originalBinding = snapshot.records.references.value.current.artifacts[0];
      const prepared = commitSuffix.find((entry) => entry.action === 'prepared');
      assert.equal(originalBinding.schemaVersion, 3, 'A uses the complete package-install binding');
      assert.equal(originalBinding.bindingFingerprint, prepared.references.current.bindingFingerprint);
      const leaseProof = createSuccessorLeaseProof({ publication: commitSuffix[6].evidence, originalBinding });
      const { nativeStore, session, seedJournal } = createSuccessorFloorSession(snapshot,
        { openSession: leaseProof.openLinuxSuccessorSession });
      try {
        seedJournal(reserveDocument.documentBytes);
        const reservedResult = await session.withLease(() => leaseProof.reserveLinuxSuccessorFloor({ session,
          transaction: reserveTransaction, candidate, documentBytes: reserveDocument.documentBytes,
          retainedBytes: reserveDocument.retainedBytes }));
        assert.equal(reservedResult.revision, 3);
        // Three creates plus three CAS replacements charged at two writes each.
        assert.equal(reservedResult.writes, 3 + 3 * 2);
        assert.equal(parseCanonicalJsonBytes(nativeStore.bytesAt(['floor', 'application-linux-x64.json'])).revision, 3);
        assert.equal(nativeStore.namesAt(['floor', 'history']).length, 4);

        const commitTransaction = transactionOf(commitSuffix[7]);
        const publication = { bindingFingerprint: commitSuffix[6].evidence.bindingFingerprint,
          manifestFingerprint: commitSuffix[6].evidence.manifestFingerprint };
        seedJournal(commitDocument.documentBytes);
        const missingReceiptBefore = nativeStore.calls.length;
        await assert.rejects(session.withLease(() => leaseProof.commitLinuxSuccessorFloor({ session,
          transaction: commitTransaction, publication, documentBytes: commitDocument.documentBytes,
          retainedBytes: commitDocument.retainedBytes })), floorRefusedWithoutWrites);
        assert.equal(nativeStore.calls.length, missingReceiptBefore, 'a missing receipt reaches no native call');

        const receiptInput = leaseProof.receiptInputForJournal(commitSuffix);
        const writesBeforeWrongLease = session.writes;
        const inspectionsBefore = leaseProof.externalRootInspections().length;
        const staleLeaseReceipt = await session.withLease(() =>
          leaseProof.inspectLinuxSuccessorPublicationForSession(session, receiptInput));
        const inspectedRoots = leaseProof.externalRootInspections().slice(inspectionsBefore);
        const originalRoot = `/opt/gjc-remote/releases/${leaseProof.originalBinding.artifactFingerprint}`;
        const successorRoot = `/opt/gjc-remote/releases/${leaseProof.binding.artifactFingerprint}`;
        assert.notEqual(originalRoot, successorRoot, 'A and B are distinct physical publication roots');
        assert.deepEqual([...new Set(inspectedRoots)].sort(), [originalRoot, successorRoot].sort());
        assert.equal(inspectedRoots.filter((path) => path === originalRoot).length, 2, 'A is scanned before and after');
        assert.equal(inspectedRoots.filter((path) => path === successorRoot).length, 2, 'B is scanned before and after');
        await assert.rejects(session.withLease(() => leaseProof.commitLinuxSuccessorFloor({ session,
          transaction: commitTransaction, publication, receipt: staleLeaseReceipt,
          documentBytes: commitDocument.documentBytes, retainedBytes: commitDocument.retainedBytes })), floorRefusedWithoutWrites);
        assert.equal(session.writes, writesBeforeWrongLease, 'a receipt from an expired lease authorizes no write');

        assert.notEqual(leaseProof.originalBinding.bindingFingerprint, leaseProof.binding.bindingFingerprint,
          'the receipt binds the original protected A binding separately from published B');
        const wrongTransactionInput = leaseProof.receiptInputForJournal(commitSuffix, { transactionId: 'tx-other' });
        const writesBeforeWrongTransaction = session.writes;
        await session.withLease(async () => {
          const wrongTransactionReceipt = await leaseProof.inspectLinuxSuccessorPublicationForSession(session,
            wrongTransactionInput);
          // The mismatch consumes this receipt before the correctly bound retry.
          assert.throws(() => leaseProof.commitLinuxSuccessorFloor({ session, transaction: commitTransaction,
            publication, receipt: wrongTransactionReceipt, documentBytes: commitDocument.documentBytes,
            retainedBytes: commitDocument.retainedBytes }), floorRefusedWithoutWrites);
          assert.throws(() => leaseProof.commitLinuxSuccessorFloor({ session, transaction: commitTransaction,
            publication, receipt: wrongTransactionReceipt, documentBytes: commitDocument.documentBytes,
            retainedBytes: commitDocument.retainedBytes }), floorRefusedWithoutWrites);
        });
        assert.equal(session.writes, writesBeforeWrongTransaction,
          'a receipt consumed by the wrong transaction cannot be reused with the correct transaction');

        const digestOnlyInput = { ...receiptInput, originalBindingFingerprint: sha('caller-only original A digest') };
        delete digestOnlyInput.originalCandidate;
        delete digestOnlyInput.originalBinding;
        const inspectionsBeforeDigestOnly = leaseProof.externalRootInspections().length;
        await assert.rejects(session.withLease(() =>
          leaseProof.inspectLinuxSuccessorPublicationForSession(session, digestOnlyInput)),
        { code: 'SERVICE_LINUX_SUCCESSOR_SESSION_REFUSED', writes: 0, ambiguous: false });
        assert.equal(leaseProof.externalRootInspections().length, inspectionsBeforeDigestOnly,
          'a caller digest without an actual A binding and candidate starts no inspection');

        const writesBeforeWrongPublication = session.writes;
        await session.withLease(async () => {
          const publicationReceipt = await leaseProof.inspectLinuxSuccessorPublicationForSession(session, receiptInput);
          const wrongPublication = { ...publication, bindingFingerprint: sha('another publication binding') };
          assert.throws(() => leaseProof.commitLinuxSuccessorFloor({ session, transaction: commitTransaction,
            publication: wrongPublication, receipt: publicationReceipt, documentBytes: commitDocument.documentBytes,
            retainedBytes: commitDocument.retainedBytes }), floorRefusedWithoutWrites);
        });
        assert.equal(session.writes, writesBeforeWrongPublication, 'wrong publication is refused before any floor write');

        const committedResult = await session.withLease(async () => {
          const receipt = await leaseProof.inspectLinuxSuccessorPublicationForSession(session, receiptInput);
          return leaseProof.commitLinuxSuccessorFloor({ session, transaction: commitTransaction, publication, receipt,
            documentBytes: commitDocument.documentBytes, retainedBytes: commitDocument.retainedBytes });
        });
        assert.equal(committedResult.revision, 4);
        assert.equal(committedResult.writes, 3 + 3 * 2);
        const floor = parseCanonicalJsonBytes(nativeStore.bytesAt(['floor', 'application-linux-x64.json']));
        assert.equal(floor.revision, 4);
        assert.equal(floor.committedSequence, 16);
        assert.equal(floor.committedManifestFingerprint, candidate.applicationManifestFingerprint);
        assert.equal(floor.activeReservation, null);
        assert.equal(nativeStore.namesAt(['floor', 'history']).length, 5);
      } finally {
        session.close();
      }
      assert.equal(nativeStore.openHandles(), 0);
      assert.equal(leaseProof.openExternalHandles(), 0);
    });
  }
});

test('matching pinned synthetic-SDK publications commit r4 through the protected 35/38 session', async t => {
  const { pinnedFloorModules } = await import('../test-fixtures/successor-lease-trust.mjs');
  const trust = await createSuccessorLeaseTrustFixture();
  t.after(() => trust.dispose());
  const { report, generator, inspector } = await pinnedFloorModules(trust.original);
  for (const createEnablementDirectory of [false, true]) {
    const fixture = await report.firstInstallReportFixture(t, { createEnablementDirectory, pinnedRelease: trust.original.binding });
    const snapshot = fixture.documents['protected-running.json'].before;
    assert.equal(snapshot.journalEntries.length, createEnablementDirectory ? 38 : 35);
    const original = snapshot.records.references.value.current.artifacts[0];
    const proof = trust.createProof(trust.successor, original, inspector.inspectLinuxSuccessorJournal);
    const { nativeStore, session, seedJournal } = createSuccessorFloorSession(snapshot, {
      openSession: proof.openLinuxSuccessorSession,
    });
    try {
      const generate = stage => generator.successorJournalFloorInput(snapshot, fixture.candidate, stage, trust.successor.binding);
      const reserve = generate('reserve');
      const prepared = parseCanonicalJsonBytes(reserve.documentBytes).entries[0];
      seedJournal(reserve.documentBytes);
      const r3 = await session.withLease(() => proof.reserveLinuxSuccessorFloor({ session, ...reserve,
        transaction: transactionOf(prepared), candidate: {
          applicationManifestFingerprint: trust.successor.binding.manifestFingerprint, releaseSequence: 16,
        } }));
      assert.equal(r3.revision, 3);
      const commit = generate('commit');
      const { entries } = parseCanonicalJsonBytes(commit.documentBytes);
      seedJournal(commit.documentBytes);
      const r4 = await session.withLease(async () => {
        const receipt = await proof.inspectLinuxSuccessorPublicationForSession(session, proof.receiptInputForJournal(entries));
        const { manifestFingerprint, bindingFingerprint } = trust.successor.binding;
        return proof.commitLinuxSuccessorFloor({ session, ...commit, receipt, transaction: transactionOf(entries[7]),
          publication: { manifestFingerprint, bindingFingerprint } });
      });
      assert.equal(r4.revision, 4);
      const live = parseCanonicalJsonBytes(nativeStore.bytesAt(['floor', 'application-linux-x64.json']));
      assert.equal(live.committedSequence, 16);
      assert.equal(live.committedPublicationFingerprint, trust.successor.binding.bindingFingerprint);
      assert.equal(live.activeReservation, null);
    } finally {
      session.close();
    }
    assert.equal(nativeStore.openHandles(), 0);
    assert.equal(proof.openExternalHandles(), 0);
  }
});

test('a real pinned synthetic-SDK receipt cannot authorize a different floor journal', async (t) => {
  const trust = await createSuccessorLeaseTrustFixture();
  t.after(() => trust.dispose());
  const proof = trust.createProof();
  const snapshot = reportSnapshot35;
  const { nativeStore, session, seedJournal } = createSuccessorFloorSession(snapshot,
    { openSession: proof.openLinuxSuccessorSession });
  const reserveSuffix = parseCanonicalJsonBytes(reportReserveInput35.documentBytes).entries;
  const reserveEntry = reserveSuffix[0];
  const reserveTransaction = transactionOf(reserveEntry);
  const candidate = { applicationManifestFingerprint: reserveEntry.plan.candidate.applicationManifestFingerprint,
    releaseSequence: reserveEntry.plan.candidate.releaseSequence };
  const commitSuffix = parseCanonicalJsonBytes(reportCommitInput35.documentBytes).entries;
  const commitTransaction = transactionOf(commitSuffix[7]);
  const publication = { bindingFingerprint: commitSuffix[6].evidence.bindingFingerprint,
    manifestFingerprint: commitSuffix[6].evidence.manifestFingerprint };
  try {
    seedJournal(reportReserveInput35.documentBytes);
    const reserveResult = await session.withLease(() => proof.reserveLinuxSuccessorFloor({ session,
      transaction: reserveTransaction, candidate, documentBytes: reportReserveInput35.documentBytes,
      retainedBytes: reportReserveInput35.retainedBytes }));
    assert.equal(reserveResult.revision, 3);
    seedJournal(reportCommitInput35.documentBytes);

    const receiptInput = proof.receiptInput({ transactionId: commitSuffix[0].transactionId,
      transactionNonce: commitSuffix[0].transactionNonce, preparedFingerprint: commitSuffix[0].transactionFingerprint,
      reserveObservedFingerprint: commitSuffix.find((entry) => entry.action === 'reserve' &&
        entry.substep === 'observed').transactionFingerprint,
      publicationObservedFingerprint: commitSuffix[6].transactionFingerprint });
    const writesBeforeReceipt = session.writes;
    await session.withLease(async () => {
      const receipt = await proof.inspectLinuxSuccessorPublicationForSession(session, receiptInput);
      assert.equal(proof.consumeLinuxSuccessorPublicationReceipt(session, receipt, proof.receiptBindings(receiptInput)), true);
    });
    assert.equal(session.writes, writesBeforeReceipt, 'publication inspection and receipt consumption are write-free');

    const floorReceiptInput = proof.receiptInput({ transactionId: commitSuffix[0].transactionId,
      transactionNonce: commitSuffix[0].transactionNonce, preparedFingerprint: commitSuffix[0].transactionFingerprint,
      reserveObservedFingerprint: commitSuffix.find((entry) => entry.action === 'reserve' &&
        entry.substep === 'observed').transactionFingerprint,
      publicationObservedFingerprint: commitSuffix[6].transactionFingerprint });
    const beforeCommit = session.writes;
    await assert.rejects(session.withLease(async () => {
      const receipt = await proof.inspectLinuxSuccessorPublicationForSession(session, floorReceiptInput);
      return proof.commitLinuxSuccessorFloor({ session, transaction: commitTransaction, publication, receipt,
        documentBytes: reportCommitInput35.documentBytes, retainedBytes: reportCommitInput35.retainedBytes });
    }), floorRefusedWithoutWrites);
    assert.equal(session.writes, beforeCommit, 'a real receipt for another pinned publication cannot write this floor');
    assert.equal(proof.openExternalHandles(), 0);
  } finally {
    session.close();
  }
  assert.equal(nativeStore.openHandles(), 0);
});

test('native CONTROL sessions reject mismatched 35/38-entry candidates without writes', async (t) => {
  for (const [label, fixture, reserveDocument] of [
    ['35-entry', reportFixture35, reportReserveInput35],
    ['38-entry', reportFixture38, reportReserveInput38],
  ]) {
    await t.test(label, async () => {
      const snapshot = fixture.documents['protected-running.json'].before;
      const { nativeStore, session, seedJournal } = createSuccessorFloorSession(snapshot);
      const reserveEntry = parseCanonicalJsonBytes(reserveDocument.documentBytes).entries[0];
      const transaction = transactionOf(reserveEntry);
      const candidate = { applicationManifestFingerprint: sha('mismatching generated candidate'),
        releaseSequence: reserveEntry.plan.candidate.releaseSequence };
      try {
        seedJournal(reserveDocument.documentBytes);
        await assert.rejects(session.withLease(() => reserveLinuxSuccessorFloor({ session, transaction, candidate,
          documentBytes: reserveDocument.documentBytes, retainedBytes: reserveDocument.retainedBytes })), (error) => {
          assert.equal(error.code, 'SERVICE_LINUX_SUCCESSOR_FLOOR_REFUSED');
          assert.equal(error.writes, 0);
          assert.equal(error.ambiguous, false);
          return true;
        });
        assert.equal(session.writes, 0);
        assert.equal(nativeStore.calls.filter(({ method, args }) => method === 'publish_service_file_atomic' ||
          method === 'remove_service_object_exact' || (method === 'open_service_directory' && args[2] === 'create-new')).length, 0);
        assert.equal(nativeStore.namesAt(['floor', 'history']).length, 3);
      } finally {
        session.close();
      }
      assert.equal(nativeStore.openHandles(), 0);
    });
  }
});

test('reserve reads before it writes and re-reads floor, witness and history after the last write', () => {
  const world = installed();
  reserveLinuxSuccessorFloor(reserveInput(world));
  const ops = world.log.map((entry) => entry.op);
  const reads = ['readFloorBindings', 'readJournal', 'readRecord', 'listFloorHistory', 'listFloorHistoryFiles', 'readFloorHistory'];
  const first = ops.findIndex((op) => !reads.includes(op));
  const last = ops.length - 1 - [...ops].reverse().findIndex((op) => !reads.includes(op));
  assert.deepEqual(ops.slice(0, 3), ['readFloorBindings', 'readRecord', 'readRecord']);
  assert.deepEqual(world.log.slice(1, 3).map((entry) => entry.name), ['floor', 'floor-witness']);
  assert.equal(first, ops.indexOf('createFloorHistory'));
  assert.equal(ops.slice(0, first).filter((op) => op === 'readFloorHistory').length, 6);
  const tail = world.log.slice(last + 1);
  assert.equal(tail[0].op, 'readFloorBindings');
  assert.deepEqual(tail.slice(1, 3).map((entry) => entry.name), ['floor', 'floor-witness']);
  assert.equal(tail.filter((entry) => entry.op === 'readFloorHistory').length, 8);
  assert.equal(tail.at(-1).op, 'readJournal');
  assert.ok(tail.some((entry) => entry.op === 'readFloorHistory' && entry.name === nameOf(3, 'reserve', UPDATE_RESERVE) && entry.file === 'state.json'));
});

test('reserve and commit write the stock records byte for byte', () => {
  const world = installed();
  const head = world.head;
  const priorFloorFacts = world.files.get('floor').facts;
  const priorWitnessFacts = world.files.get('floor-witness').facts;
  reserveLinuxSuccessorFloor(reserveInput(world));
  const name = nameOf(3, 'reserve', UPDATE_RESERVE);
  const dir = world.dirs.get(name);
  const expected = revisionRecords({ previous: head, action: 'reserve', tx: UPDATE_RESERVE,
    fields: reserveFields(head, UPDATE_RESERVE, 16, MANIFEST_B), identity: dir.identity });
  assert.deepEqual(expected.intent.previousFloorFileFacts, priorFloorFacts);
  assert.deepEqual(expected.intent.previousWitnessFileFacts, priorWitnessFacts);
  assert.ok(dir.files.get('intent.json').bytes.equals(bytesOf(expected.intent)));
  assert.ok(world.files.get('floor').bytes.equals(bytesOf(expected.floor)));
  assert.ok(world.files.get('floor-witness').bytes.equals(bytesOf(expected.stableWitness)));
  assert.ok(world.log.filter((entry) => entry.op === 'publishRecord')[0].bytes.equals(bytesOf(expected.intendedWitness)));
  const state = expected.stateFor(world.files.get('floor').facts, world.files.get('floor-witness').facts);
  assert.ok(dir.files.get('state.json').bytes.equals(bytesOf(state)));

  const afterReserve = { state, floor: expected.floor, witness: expected.stableWitness,
    floorFacts: world.files.get('floor').facts, witnessFacts: world.files.get('floor-witness').facts };
  world.setJournal([...g1JournalTransactions(), ...successorJournalTransactions('commit')]);
  commitLinuxSuccessorFloor(commitInput(world));
  const commitName = nameOf(4, 'commit', UPDATE_COMMIT);
  const commitDir = world.dirs.get(commitName);
  const commitExpected = revisionRecords({ previous: afterReserve, action: 'commit', tx: UPDATE_COMMIT,
    fields: commitFields(afterReserve, UPDATE_COMMIT, BINDING_B), identity: commitDir.identity });
  assert.ok(commitDir.files.get('intent.json').bytes.equals(bytesOf(commitExpected.intent)));
  assert.ok(world.files.get('floor').bytes.equals(bytesOf(commitExpected.floor)));
  assert.ok(world.files.get('floor-witness').bytes.equals(bytesOf(commitExpected.stableWitness)));
  const commitState = commitExpected.stateFor(world.files.get('floor').facts, world.files.get('floor-witness').facts);
  assert.ok(commitDir.files.get('state.json').bytes.equals(bytesOf(commitState)));
});

test('commit writes revision r4 in the same order, commits sequence 16 and clears the reservation', () => {
  const world = reserved();
  const before = liveFloor(world);
  const priorFloor = world.files.get('floor');
  const result = commitLinuxSuccessorFloor(commitInput(world));
  const floor = liveFloor(world);
  assert.equal(Object.isFrozen(result), true);
  assert.deepEqual(Object.keys(result).sort(), ['floorFingerprint', 'revision', 'writes']);
  assert.equal(result.writes, 6);
  assert.equal(result.revision, 4);
  assert.equal(result.floorFingerprint, floor.floorFingerprint);
  assert.notEqual(result.floorFingerprint, before.floorFingerprint);
  assert.equal(floor.committedSequence, 16);
  assert.equal(floor.committedManifestFingerprint, MANIFEST_B);
  assert.equal(floor.committedPublicationFingerprint, BINDING_B);
  assert.equal(floor.committedTransactionId, UPDATE_COMMIT.transactionId);
  assert.equal(floor.committedTransactionFingerprint, UPDATE_COMMIT.transactionFingerprint);
  assert.equal(floor.activeReservation, null);
  assert.equal(floor.highestReservedSequence, 16);
  assert.deepEqual(mutationsOf(world), MUTATION_ORDER);
  assert.ok(world.dirs.has(nameOf(4, 'commit', UPDATE_COMMIT)));
  assert.ok(world.log.filter((entry) => entry.op === 'publishRecord')[1].expected.bytes.equals(priorFloor.bytes));
  assertSnapshotRelations(world, [null, 'reserve', 'commit', 'reserve', 'commit']);
});

// --- reserve refusals: zero writes ---------------------------------------------------------------

test('reserve refuses every wrong starting state without a single write', async (t) => {
  const cases = {
    'already reserved by this update': () => reserved(),
    'already committed at sequence 16': () => { const world = reserved(); world.install('commit', UPDATE_COMMIT, (head) => commitFields(head, UPDATE_COMMIT, BINDING_B)); return world; },
    'first install committed at 16 instead of 15': () => installed({ sequence: 16 }),
    'history r2 missing': () => { const world = installed(); world.dirs.delete(nameOf(2, 'commit', G1_COMMIT)); return world; },
    'history r2 without state.json': () => { const world = installed(); world.dirs.get(nameOf(2, 'commit', G1_COMMIT)).files.delete('state.json'); return world; },
    'history r1 without intent.json': () => { const world = installed(); world.dirs.get(nameOf(1, 'reserve', G1_RESERVE)).files.delete('intent.json'); return world; },
    'history only r0 and r1 with the floor at r2': () => { const world = installed(); world.dirs.delete(nameOf(2, 'commit', G1_COMMIT)); return world; },
    'extra empty history directory r3': () => { const world = installed(); world.addDirectory(nameOf(3, 'reserve', UPDATE_RESERVE)); return world; },
    'history numbering gap': () => { const world = installed(); const dir = world.dirs.get(nameOf(2, 'commit', G1_COMMIT)); world.dirs.delete(nameOf(2, 'commit', G1_COMMIT)); world.dirs.set(nameOf(4, 'commit', G1_COMMIT), dir); return world; },
    'malformed history name': () => { const world = installed(); world.addDirectory('application-linux-x64-r3-oops'); return world; },
    'witness is an intent witness': () => { const world = installed(); const witness = liveWitness(world); const intent = buildServiceFloorWitness({ ...witness, state: 'intent', action: 'commit', component: 'daemon', serviceKey: KEY, transactionId: 'tx-first', transactionNonce: G1_COMMIT.transactionNonce, transactionFingerprint: G1_COMMIT.transactionFingerprint, intendedFloorFingerprint: sha('x'), witnessFingerprint: null }); world.put('floor-witness', bytesOf(intent)); return world; },
    'witness does not match the floor': () => { const world = installed(); const witness = liveWitness(world); world.put('floor-witness', bytesOf(buildServiceFloorWitness({ ...witness, currentFloorFingerprint: sha('other floor'), witnessFingerprint: null }))); return world; },
    'floor for another manifest': () => { const world = installed(); const floor = liveFloor(world); world.put('floor', bytesOf(buildServiceSequenceFloor({ ...floor, committedManifestFingerprint: sha('other'), highestReservedManifestFingerprint: sha('other'), floorFingerprint: null }))); return world; },
    'floor rewritten with the same bytes but other file facts': () => { const world = installed(); world.put('floor', world.files.get('floor').bytes); return world; },
    'floor at an older revision': () => { const world = installed(); const previous = world.head; world.put('floor', bytesOf(buildServiceSequenceFloor({ ...liveFloor(world), revision: 1, floorFingerprint: null }))); assert.ok(previous); return world; },
    'floor file absent': () => { const world = installed(); world.files.delete('floor'); return world; },
    'witness file absent': () => { const world = installed(); world.files.delete('floor-witness'); return world; },
    'floor bytes not canonical': () => { const world = installed(); world.put('floor', Buffer.from(` ${world.files.get('floor').bytes}`)); return world; },
  };
  for (const [name, build] of Object.entries(cases)) {
    await t.test(name, () => {
      const world = build();
      assertNoWrites(world, () => reserveLinuxSuccessorFloor(reserveInput(world)));
    });
  }
});

test('reserve refuses a candidate that is the manifest already committed', () => {
  const world = installed();
  assertNoWrites(world, () => reserveLinuxSuccessorFloor(reserveInput(world, { candidate: { ...CANDIDATE, applicationManifestFingerprint: MANIFEST_A } })));
});

test('reserve refuses a candidate that differs from the prepared successor in the same journal session', () => {
  const world = installed();
  assertNoWrites(world, () => reserveLinuxSuccessorFloor(reserveInput(world, {
    candidate: { applicationManifestFingerprint: sha('another prepared candidate'), releaseSequence: 16 },
  })));
});

test('reserve refuses malformed inputs without touching the session', async (t) => {
  const world = installed();
  const cases = {
    'unknown input key': { extra: 1 },
    'candidate extra key': { candidate: { ...CANDIDATE, extra: 1 } },
    'candidate sequence 15': { candidate: { ...CANDIDATE, releaseSequence: 15 } },
    'candidate sequence 17': { candidate: { ...CANDIDATE, releaseSequence: 17 } },
    'candidate sequence as text': { candidate: { ...CANDIDATE, releaseSequence: '16' } },
    'candidate manifest not a digest': { candidate: { ...CANDIDATE, applicationManifestFingerprint: 'abc' } },
    'candidate with accessor': { candidate: Object.defineProperty({ releaseSequence: 16 }, 'applicationManifestFingerprint', { enumerable: true, get: () => MANIFEST_B }) },
    'candidate with prototype': { candidate: Object.assign(Object.create({}), CANDIDATE) },
    'candidate is a proxy': { candidate: new Proxy({ ...CANDIDATE }, {}) },
    'transaction without nonce': { transaction: { transactionId: 'tx', transactionFingerprint: sha('t') } },
    'transaction id unsafe': { transaction: { ...UPDATE_RESERVE, transactionId: '../x' } },
    'transaction nonce short': { transaction: { ...UPDATE_RESERVE, transactionNonce: '12' } },
    'transaction id is a number': { transaction: { ...UPDATE_RESERVE, transactionId: 5 } },
    'transaction nonce is a number': { transaction: { ...UPDATE_RESERVE, transactionNonce: 12345678901234567890123456789012 } },
    'session is a proxy': { session: new Proxy(world.session, {}) },
    'transaction fingerprint not a digest': { transaction: { ...UPDATE_RESERVE, transactionFingerprint: 'x' } },
    'transaction extra key': { transaction: { ...UPDATE_RESERVE, extra: 1 } },
    'session without independent floor bindings': { session: { ...world.session, readFloorBindings: undefined } },
    'session without history file listing': { session: { ...world.session, listFloorHistoryFiles: undefined } },
    'session without journal read': { session: { ...world.session, readJournal: undefined } },
    'session missing a member': { session: { ...world.session, publishFloorHistory: undefined } },
    'session absent': { session: null },
  };
  for (const [name, patch] of Object.entries(cases)) {
    await t.test(name, () => {
      world.reset();
      refused(() => reserveLinuxSuccessorFloor({ ...reserveInput(world), ...patch }), { writes: 0, ambiguous: false });
      assert.equal(world.log.length, 0);
    });
  }
  refused(() => reserveLinuxSuccessorFloor(null), { writes: 0, ambiguous: false });
  refused(() => reserveLinuxSuccessorFloor([]), { writes: 0, ambiguous: false });
});

// --- commit refusals: zero writes ----------------------------------------------------------------

test('commit requires a one-shot receipt and spends it before any floor write', () => {
  const missingWorld = reserved();
  missingWorld.reset();
  const missingReceipt = commitInput(missingWorld);
  delete missingReceipt.receipt;
  assertNoWrites(missingWorld, () => commitLinuxSuccessorFloor(missingReceipt));

  const reuseWorld = reserved();
  reuseWorld.reset();
  const input = commitInput(reuseWorld);
  const wrongPublication = { ...PUBLICATION, bindingFingerprint: sha('mismatching publication') };
  refused(() => commitLinuxSuccessorFloor({ ...input, publication: wrongPublication }), { writes: 0, ambiguous: false });
  assert.equal(reuseWorld.mutations, 0);
  refused(() => commitLinuxSuccessorFloor(input), { writes: 0, ambiguous: false });
  assert.equal(reuseWorld.mutations, 0, 'the spent receipt cannot authorize a later write');
});

test('commit refuses a missing, foreign or mismatching reservation without a single write', async (t) => {
  const foreign = { transactionId: 'tx-other', transactionNonce: '3'.repeat(32), transactionFingerprint: sha('other prepared') };
  const cases = {
    'no reservation': { world: () => installed() },
    'already committed': { world: () => { const world = reserved(); world.install('commit', UPDATE_COMMIT, (head) => commitFields(head, UPDATE_COMMIT, BINDING_B)); return world; } },
    'reservation of another transaction id': { world: () => { const world = installed(); world.install('reserve', foreign, (head) => reserveFields(head, foreign, 16, MANIFEST_B)); return world; } },
    'reservation of another nonce': { world: () => { const other = { ...UPDATE_RESERVE, transactionNonce: '3'.repeat(32) }; const world = installed(); world.install('reserve', other, (head) => reserveFields(head, other, 16, MANIFEST_B)); return world; } },
    'reservation of another candidate manifest': { world: () => { const world = installed(); world.install('reserve', UPDATE_RESERVE, (head) => reserveFields(head, UPDATE_RESERVE, 16, sha('manifest C'))); return world; } },
    'reservation for sequence 17': { world: () => { const world = installed(); world.install('reserve', UPDATE_RESERVE, (head) => reserveFields(head, UPDATE_RESERVE, 17, MANIFEST_B)); return world; } },
    'first install committed at 16, update reserved 17': { world: () => { const world = installed({ sequence: 16 }); world.install('reserve', UPDATE_RESERVE, (head) => reserveFields(head, UPDATE_RESERVE, 17, MANIFEST_B)); return world; }, publication: PUBLICATION },
    'transaction fingerprint of the reservation reused': { world: () => reserved(), transaction: UPDATE_RESERVE },
    'transaction id differs from the reservation': { world: () => reserved(), transaction: { ...UPDATE_COMMIT, transactionId: 'tx-other' } },
    'transaction nonce differs from the reservation': { world: () => reserved(), transaction: { ...UPDATE_COMMIT, transactionNonce: '3'.repeat(32) } },
    'publication of another manifest': { world: () => reserved(), publication: { ...PUBLICATION, manifestFingerprint: sha('manifest C') } },
    'publication binding differs from publish-release observed in the journal': {
      world: () => reserved(), publication: { ...PUBLICATION, bindingFingerprint: sha('another publication binding') },
    },
    'history r3 without state.json': { world: () => { const world = reserved(); world.dirs.get(nameOf(3, 'reserve', UPDATE_RESERVE)).files.delete('state.json'); return world; } },
    'history r3 missing while the floor claims revision 3': { world: () => { const world = reserved(); world.dirs.delete(nameOf(3, 'reserve', UPDATE_RESERVE)); return world; } },
    'extra history directory r4': { world: () => { const world = reserved(); world.addDirectory(nameOf(4, 'commit', UPDATE_COMMIT)); return world; } },
    'witness does not match the floor': { world: () => { const world = reserved(); const witness = liveWitness(world); world.put('floor-witness', bytesOf(buildServiceFloorWitness({ ...witness, currentFloorFingerprint: sha('other floor'), witnessFingerprint: null }))); return world; } },
    'floor was replaced after r3': { world: () => { const world = reserved(); world.put('floor', world.files.get('floor').bytes); return world; } },
    'history r1 reserve rewritten to another transaction chain': { world: () => { const world = reserved(); world.dirs.get(nameOf(1, 'reserve', G1_RESERVE)).files.delete('intent.json'); return world; } },
  };
  for (const [name, spec] of Object.entries(cases)) {
    await t.test(name, () => {
      const world = spec.world();
      world.reset();
      const input = commitInput(world, { ...(spec.transaction ? { transaction: spec.transaction } : {}), ...(spec.publication ? { publication: spec.publication } : {}) });
      assertNoWrites(world, () => commitLinuxSuccessorFloor(input));
    });
  }
});

test('commit refuses malformed inputs without touching the session', async (t) => {
  const world = reserved();
  const cases = {
    'unknown input key': { extra: 1 },
    'publication extra key': { publication: { ...PUBLICATION, extra: 1 } },
    'publication binding not a digest': { publication: { ...PUBLICATION, bindingFingerprint: 'x' } },
    'publication manifest not a digest': { publication: { ...PUBLICATION, manifestFingerprint: 'x' } },
    'publication missing': { publication: undefined },
    'transaction nonce short': { transaction: { ...UPDATE_COMMIT, transactionNonce: '12' } },
    'session missing a member': { session: { ...world.session, publishRecord: undefined } },
  };
  for (const [name, patch] of Object.entries(cases)) {
    await t.test(name, () => {
      world.reset();
      refused(() => commitLinuxSuccessorFloor({ ...commitInput(world), ...patch }), { writes: 0, ambiguous: false });
      assert.equal(world.log.length, 0);
    });
  }
});

// --- failure injection at every write position ---------------------------------------------------

for (const [label, run, start] of [
  ['reserve', (world) => reserveLinuxSuccessorFloor(reserveInput(world)), () => installed()],
  ['commit', (world) => commitLinuxSuccessorFloor(commitInput(world)), () => reserved()],
]) {
  for (let position = 1; position <= 6; position += 1) {
    for (const performed of [false, true]) {
      test(`${label}: failure ${performed ? 'after performing' : 'instead of'} write ${position} stops at once`, () => {
        const world = start();
        world.reset();
        world.fault = { at: position, performed };
        const writes = position - 1 + (performed ? 1 : 0);
        refused(() => run(world), { writes, ambiguous: writes > 0 });
        assert.equal(world.log.length > 0 && world.log.at(-1).mutation, true, 'the failing call is the last call made');
        assert.equal(world.mutations, position, 'no mutating call after the failing one');
        assert.deepEqual(mutationsOf(world), MUTATION_ORDER.slice(0, position));
        const last = world.log.at(-1);
        assert.equal(world.log.filter((entry) => entry === last).length, 1);
      });
    }
  }
  test(`${label}: a failure the session itself reports as ambiguous stays ambiguous before any performed write`, () => {
    const world = start();
    world.reset();
    world.fault = { at: 1, performed: false, ambiguous: true };
    refused(() => run(world), { writes: 0, ambiguous: true });
    assert.equal(world.mutations, 1);
  });
  test(`${label}: a write whose result is not a positive write count is refused and ambiguous`, () => {
    for (const writes of [0, 2.5, '1', undefined]) {
      const world = start();
      world.reset();
      const publish = world.session.createFloorHistory;
      world.session.createFloorHistory = (name) => { publish(name); return { writes }; };
      refused(() => run(world), { writes: 0, ambiguous: true });
      assert.equal(world.mutations, 1);
    }
  });
  test(`${label}: a concurrent change of the floor between read and write fails the compare-and-set and nothing is retried`, () => {
    const world = start();
    world.reset();
    world.beforeMutation = (index) => { if (index === 1) world.put('floor', world.files.get('floor').bytes); };
    refused(() => run(world), { writes: 3, ambiguous: true });
    assert.deepEqual(mutationsOf(world), MUTATION_ORDER.slice(0, 4));
  });
  test(`${label}: a concurrent change of the witness between read and write fails the compare-and-set`, () => {
    const world = start();
    world.reset();
    world.beforeMutation = (index) => { if (index === 1) world.put('floor-witness', world.files.get('floor-witness').bytes); };
    refused(() => run(world), { writes: 2, ambiguous: true });
    assert.deepEqual(mutationsOf(world), MUTATION_ORDER.slice(0, 3));
  });
  test(`${label}: a history directory that already exists is not reused`, () => {
    const world = start();
    const action = label === 'reserve' ? nameOf(3, 'reserve', UPDATE_RESERVE) : nameOf(4, 'commit', UPDATE_COMMIT);
    // The directory appears after the read phase: a second writer won the create-new.
    world.reset();
    world.beforeMutation = (index) => { if (index === 1) world.dirs.set(action, world.dirs.get(action) ?? { identity: world.identity(), files: new Map() }); };
    const create = world.session.createFloorHistory;
    world.session.createFloorHistory = (name) => { world.dirs.set(name, { identity: world.identity(), files: new Map() }); return create(name); };
    refused(() => run(world), { writes: 0, ambiguous: false });
    assert.equal(world.mutations, 1);
  });
}

// --- final re-read disagreement ------------------------------------------------------------------

test('a final re-read that disagrees with what was written is refused with all six writes reported', async (t) => {
  const stale = (name, hook) => ({ name, hook });
  const cases = [
    stale('independent root binding differs', (op, args, result) => op === 'readFloorBindings'
      ? { ...result, rootBindingFingerprint: sha('another root') } : result),
    stale('independent registration differs', (op, args, result) => op === 'readFloorBindings'
      ? { ...result, registrationFingerprint: sha('another registration') } : result),
    stale('floor bytes differ', (op, args, result) => op === 'readRecord' && args[0] === 'floor'
      ? { ...result, bytes: Buffer.from(bytesOf(buildServiceSequenceFloor({ ...JSON.parse(result.bytes), committedSequence: 15, floorFingerprint: null, previousHistoryStateFingerprint: sha('p') }))) } : result),
    stale('floor facts differ', (op, args, result) => op === 'readRecord' && args[0] === 'floor' ? { ...result, facts: { ...result.facts, inode: '9999' } } : result),
    stale('witness is back to the intent', (op, args, result) => op === 'readRecord' && args[0] === 'floor-witness'
      ? { ...result, bytes: Buffer.from(bytesOf({ ...JSON.parse(result.bytes), state: 'intent' })) } : result),
    stale('witness facts differ', (op, args, result) => op === 'readRecord' && args[0] === 'floor-witness' ? { ...result, facts: { ...result.facts, inode: '9999' } } : result),
    stale('new state.json missing', (op, args, result) => op === 'readFloorHistory' && args[1] === 'state.json' && /-r000000000000000[34]-/.test(args[0]) ? { present: false } : result),
    stale('new intent.json missing', (op, args, result) => op === 'readFloorHistory' && args[1] === 'intent.json' && /-r000000000000000[34]-/.test(args[0]) ? { present: false } : result),
    stale('new state.json facts differ', (op, args, result) => op === 'readFloorHistory' && args[1] === 'state.json' && /-r000000000000000[34]-/.test(args[0]) ? { ...result, facts: { ...result.facts, inode: '9999' } } : result),
    stale('the new directory identity differs', (op, args, result) => op === 'listFloorHistory' ? result.map((entry) => /-r000000000000000[34]-/.test(entry.name) ? { ...entry, identity: { ...entry.identity, inode: '9999' } } : entry) : result),
    stale('an extra history directory appears', (op, args, result) => op === 'listFloorHistory' ? [...result, { name: nameOf(9, 'commit', UPDATE_COMMIT), identity: result[0].identity }] : result),
    stale('the new directory vanished', (op, args, result) => op === 'listFloorHistory' ? result.filter((entry) => !/-r000000000000000[34]-/.test(entry.name)) : result),
    stale('an old history intent is missing from its directory', (op, args, result) =>
      op === 'listFloorHistoryFiles' && /-r0000000000000001-/.test(args[0]) ? result.filter((entry) => entry.name !== 'intent.json') : result),
    stale('an old history state is missing from its directory', (op, args, result) =>
      op === 'listFloorHistoryFiles' && /-r0000000000000001-/.test(args[0]) ? result.filter((entry) => entry.name !== 'state.json') : result),
    stale('an old history directory contains an unexpected file', (op, args, result) =>
      op === 'listFloorHistoryFiles' && /-r0000000000000001-/.test(args[0])
        ? [...result, { name: 'surprise.json', identity: result[0].identity }] : result),
    stale('a listed history file identity differs from its read facts', (op, args, result) =>
      op === 'listFloorHistoryFiles' && /-r0000000000000001-/.test(args[0])
        ? result.map((entry) => entry.name === 'intent.json' ? { ...entry, identity: { ...entry.identity, inode: '9999' } } : entry) : result),
  ];
  for (const [label, run, start] of [
    ['reserve', (world) => reserveLinuxSuccessorFloor(reserveInput(world)), () => installed()],
    ['commit', (world) => commitLinuxSuccessorFloor(commitInput(world)), () => reserved()],
  ]) {
    for (const { name, hook } of cases) {
      await t.test(`${label}: ${name}`, () => {
        const world = start();
        world.reset();
        world.lie = hook;
        refused(() => run(world), { writes: 6, ambiguous: true });
        assert.equal(world.mutations, 6);
      });
    }
  }
});

test('reserve then commit is the whole update floor sequence and history stays r0..r4', () => {
  const world = installed();
  const reserve = reserveLinuxSuccessorFloor(reserveInput(world));
  world.setJournal([...g1JournalTransactions(), ...successorJournalTransactions('commit')]);
  const commit = commitLinuxSuccessorFloor(commitInput(world));
  assert.equal(world.mutations, 12);
  assert.equal(reserve.revision + 1, commit.revision);
  assert.equal(liveFloor(world).previousHistoryStateFingerprint, JSON.parse(world.dirs.get(nameOf(3, 'reserve', UPDATE_RESERVE)).files.get('state.json').bytes).stateFingerprint);
  assertSnapshotRelations(world, [null, 'reserve', 'commit', 'reserve', 'commit']);
  // A second commit finds r0..r4 and refuses.
  world.reset();
  assertNoWrites(world, () => commitLinuxSuccessorFloor(commitInput(world)));
});

// --- read-phase tampering ------------------------------------------------------------------------
// The fake answers every read through `world.pre` while no write has happened, so each case changes
// one thing the module must notice before it performs its first write.

const FLOWS = [
  ['reserve', () => installed(), (world) => reserveLinuxSuccessorFloor(reserveInput(world))],
  ['commit', () => reserved(), (world) => commitLinuxSuccessorFloor(commitInput(world))],
];

function rewriteNewest(world, { intent, state }) {
  const dir = world.dirs.get([...world.dirs.keys()].sort().at(-1));
  let intentRecord = JSON.parse(dir.files.get('intent.json').bytes);
  const stateRecord = JSON.parse(dir.files.get('state.json').bytes);
  if (intent) {
    intent(intentRecord);
    intentRecord = buildServiceFloorHistoryIntent({ ...intentRecord, intentFingerprint: null });
    world.putFile(dir, 'intent.json', bytesOf(intentRecord));
  }
  stateRecord.intentFingerprint = intentRecord.intentFingerprint;
  if (state) state(stateRecord);
  world.putFile(dir, 'state.json', bytesOf(buildServiceFloorHistoryState({ ...stateRecord, stateFingerprint: null })));
}

for (const [label, start, run] of FLOWS) {
  const refuse = (name, tamper) => test(`${label}: ${name}`, () => {
    const world = start();
    world.reset();
    tamper(world);
    assertNoWrites(world, () => run(world));
  });
  const read = (name, hook) => refuse(name, (world) => { world.pre = (op, args, result, writes) => (writes === 0 ? hook(op, args, result) : result); });
  const fileRead = (name, patch) => read(name, (op, args, result) => (op === 'readRecord' && args[0] === 'floor' ? patch(result) : result));
  const historyRead = (name, patch) => read(name, (op, args, result) => (op === 'readFloorHistory' && args[1] === 'state.json' ? patch(result, args) : result));

  read('independent root binding differs from r0', (op, args, result) => op === 'readFloorBindings'
    ? { ...result, rootBindingFingerprint: sha('different root') } : result);
  read('independent registration differs from r0', (op, args, result) => op === 'readFloorBindings'
    ? { ...result, registrationFingerprint: sha('different registration') } : result);
  read('floor bindings have an extra field', (op, args, result) => op === 'readFloorBindings' ? { ...result, extra: true } : result);
  read('history file listing is not an array', (op, args, result) => op === 'listFloorHistoryFiles' ? { length: 1 } : result);
  read('history file listing has an extra item key', (op, args, result) => op === 'listFloorHistoryFiles'
    ? result.map((item) => ({ ...item, extra: true })) : result);
  read('history file identity is not a control file', (op, args, result) => op === 'listFloorHistoryFiles'
    ? result.map((item) => ({ ...item, identity: { ...item.identity, profile: 'service-control-directory' } })) : result);
  read('bootstrap directory has an unexpected file', (op, args, result) => op === 'listFloorHistoryFiles' && /-r0{16}-bootstrap$/.test(args[0])
    ? [...result, { name: 'intent.json', identity: result[0].identity }] : result);
  read('historical directory has an unexpected file', (op, args, result) => op === 'listFloorHistoryFiles' && /-r0000000000000001-/.test(args[0])
    ? [...result, { name: 'extra.json', identity: result[0].identity }] : result);
  read('historical directory is missing its state', (op, args, result) => op === 'listFloorHistoryFiles' && /-r0000000000000001-/.test(args[0])
    ? result.filter((item) => item.name !== 'state.json') : result);
  fileRead('floor bytes are a string', (result) => ({ ...result, bytes: String(result.bytes) }));
  fileRead('floor bytes are empty', (result) => ({ ...result, bytes: Buffer.alloc(0) }));
  fileRead('floor size fact is wrong', (result) => ({ ...result, facts: { ...result.facts, size: result.facts.size + 1 } }));
  fileRead('floor digest fact is wrong', (result) => ({ ...result, facts: { ...result.facts, sha256: sha('x') } }));
  fileRead('floor read result is null', () => null);
  historyRead('history read result is null', () => null);
  historyRead('history present is not a boolean', (result) => ({ ...result, present: 1 }));
  read('listing is not an array', (op, args, result) => (op === 'listFloorHistory' ? { length: 3 } : result));
  read('listing item has an extra key', (op, args, result) => (op === 'listFloorHistory' ? result.map((item) => ({ ...item, extra: 1 })) : result));
  read('listing repeats a revision', (op, args, result) => (op === 'listFloorHistory' ? [...result, result.at(-1)] : result));
  read('listing identity is not a control directory', (op, args, result) => (op === 'listFloorHistory'
    ? result.map((item, index) => (index === 0 ? { ...item, identity: { ...item.identity, mode: 0o40755 } } : item)) : result));
  read('listing identity owner differs on one entry', (op, args, result) => (op === 'listFloorHistory'
    ? result.map((item, index) => (index === 1 ? { ...item, identity: { ...item.identity, owner: 'uid:1001' } } : item)) : result));
  read('two history directories share an identity', (op, args, result) => (op === 'listFloorHistory'
    ? result.map((item, index) => (index === 1 ? { ...item, identity: result[0].identity } : item)) : result));
  refuse('the bootstrap revision carries an intent', (world) => {
    world.dirs.get(nameOf(0)).files.set('intent.json', world.dirs.get(nameOf(1, 'reserve', G1_RESERVE)).files.get('intent.json'));
  });
  refuse('the newest state is for another root binding', (world) => rewriteNewest(world, { state: (state) => { state.rootBindingFingerprint = sha('other root'); } }));
  refuse('the newest state is for another registration', (world) => rewriteNewest(world, { state: (state) => { state.registrationFingerprint = sha('other registration'); } }));
  refuse('the newest state names another floor', (world) => rewriteNewest(world, { state: (state) => { state.floorFingerprint = sha('other floor'); } }));
  refuse('the newest state names another witness', (world) => rewriteNewest(world, { state: (state) => { state.witnessFingerprint = sha('other witness'); } }));
  refuse('the newest intent names another previous witness', (world) => rewriteNewest(world, { intent: (intent) => { intent.previousWitnessFingerprint = sha('other'); } }));
  refuse('the floor and witness facts of the newest state share one file', (world) => rewriteNewest(world, { state: (state) => {
    state.witnessFileFacts = { ...state.floorFileFacts, sha256: state.witnessFileFacts.sha256 };
  } }));
  refuse('the live witness is not the newest stable witness', (world) => {
    const witness = liveWitness(world);
    world.put('floor-witness', bytesOf(buildServiceFloorWitness({ ...witness, rootBindingFingerprint: sha('other root'), witnessFingerprint: null })));
  });
}

test('commit refuses a reservation whose recorded component or service key differs from the history', () => {
  for (const [field, value] of [['serviceKey', `gjc-other-daemon-${sha('k')}`]]) {
    const world = reserved();
    const floor = liveFloor(world);
    world.put('floor', bytesOf(buildServiceSequenceFloor({ ...floor, activeReservation: { ...floor.activeReservation, [field]: value }, floorFingerprint: null })));
    world.reset();
    assertNoWrites(world, () => commitLinuxSuccessorFloor(commitInput(world)));
  }
});

test('reserve refuses a floor whose revision or committed sequence is not the first-install floor', () => {
  for (const patch of [{ committedSequence: 14, committedManifestFingerprint: MANIFEST_A, highestReservedSequence: 15 }, { revision: 3 }]) {
    const world = installed();
    world.put('floor', bytesOf(buildServiceSequenceFloor({ ...liveFloor(world), ...patch, floorFingerprint: null })));
    world.reset();
    assertNoWrites(world, () => reserveLinuxSuccessorFloor(reserveInput(world)));
  }
});

test('a mutating result with a malformed shape is refused and ambiguous, stopping at that call', () => {
  const world = installed();
  world.reset();
  const create = world.session.createFloorHistory;
  world.session.createFloorHistory = (name) => { create(name); return { writes: 1, extra: 1 }; };
  refused(() => reserveLinuxSuccessorFloor(reserveInput(world)), { writes: 0, ambiguous: true });
  assert.equal(world.mutations, 1);
  for (const [method, patch, position] of [
    ['publishFloorHistory', (facts) => ({ ...facts, size: facts.size + 1 }), 2],
    ['publishFloorHistory', (facts) => ({ ...facts, sha256: sha('x') }), 2],
    ['publishFloorHistory', (facts) => ({ ...facts, owner: 'uid:1001' }), 2],
    ['publishRecord', (facts) => ({ ...facts, size: facts.size + 1 }), 3],
    ['publishRecord', (facts) => ({ ...facts, sha256: sha('x') }), 3],
    ['publishRecord', (facts) => ({ ...facts, owner: 'uid:1001' }), 3],
  ]) {
    const other = installed();
    other.reset();
    const original = other.session[method];
    other.session[method] = (...args) => { const result = original(...args); return { ...result, facts: patch(result.facts) }; };
    refused(() => reserveLinuxSuccessorFloor(reserveInput(other)), { writes: position, ambiguous: true });
    assert.equal(other.mutations, position, 'stops at the first wrong answer');
  }
});

test('a final read of intent.json or state.json with other file facts than the write returned is refused', () => {
  for (const file of ['intent.json', 'state.json']) {
    const world = installed();
    world.reset();
    world.afterMutation = (index) => {
      if (index !== 6) return;
      const dir = world.dirs.get(nameOf(3, 'reserve', UPDATE_RESERVE));
      world.putFile(dir, file, dir.files.get(file).bytes);
    };
    refused(() => reserveLinuxSuccessorFloor(reserveInput(world)), { writes: 6, ambiguous: true });
  }
});

test('floor bytes, history bytes and file facts that are inconsistent with each other are refused before any write', () => {
  const buffers = (patch) => (world) => { world.pre = (op, args, result, writes) => (writes === 0 ? patch(op, args, result) : result); };
  for (const patch of [
    (op, args, result) => (op === 'readRecord' && args[0] === 'floor' ? { ...result, bytes: new Uint8Array(result.bytes) } : result),
    (op, args, result) => (op === 'readFloorHistory' && args[1] === 'state.json' ? { ...result, facts: { ...result.facts, size: result.facts.size + 1 } } : result),
    (op, args, result) => (op === 'readFloorHistory' && args[1] === 'state.json' ? { ...result, facts: { ...result.facts, sha256: sha('x') } } : result),
  ]) {
    const world = installed();
    world.reset();
    buffers(patch)(world);
    assertNoWrites(world, () => reserveLinuxSuccessorFloor(reserveInput(world)));
  }
});

// --- isolated corruptions: each violates exactly one relation and every record stays valid -------

const NEWEST_PATCHES = [
  ['state names another intent', { state: (state) => { state.intentFingerprint = sha('other intent'); } }],
  ['state records another intended floor digest', { state: (state) => {
    const digest = sha('other floor bytes');
    state.floorRecordSha256 = digest;
    state.floorFileFacts = { ...state.floorFileFacts, sha256: digest };
  } }],
  ['state records another stable witness digest', { state: (state) => {
    const digest = sha('other witness bytes');
    state.witnessRecordSha256 = digest;
    state.witnessFileFacts = { ...state.witnessFileFacts, sha256: digest };
  } }],
  ['intent names another previous floor', { intent: (intent) => {
    intent.previousFloorFingerprint = sha('pf');
    intent.intendedWitness = buildServiceFloorWitness({ ...intent.intendedWitness, currentFloorFingerprint: sha('pf'), witnessFingerprint: null });
  } }],
  ['intent names another previous floor record digest', { intent: (intent) => {
    intent.previousFloorRecordSha256 = sha('pfr');
    intent.previousFloorFileFacts = { ...intent.previousFloorFileFacts, sha256: sha('pfr') };
  } }],
  ['intent names another previous witness record digest', { intent: (intent) => {
    intent.previousWitnessRecordSha256 = sha('pwr');
    intent.previousWitnessFileFacts = { ...intent.previousWitnessFileFacts, sha256: sha('pwr') };
  } }],
  ['intent names other previous floor file facts', { intent: (intent) => { intent.previousFloorFileFacts = { ...intent.previousFloorFileFacts, inode: '9998' }; } }],
  ['intent names other previous witness file facts', { intent: (intent) => { intent.previousWitnessFileFacts = { ...intent.previousWitnessFileFacts, inode: '9997' }; } }],
];

function newestDirectory(world) { return world.dirs.get([...world.dirs.keys()].sort().at(-1)); }
function rewriteState(world, patch) {
  const dir = newestDirectory(world);
  const state = JSON.parse(dir.files.get('state.json').bytes);
  patch(state);
  world.putFile(dir, 'state.json', bytesOf(buildServiceFloorHistoryState({ ...state, stateFingerprint: null })));
}

for (const [label, start, run] of FLOWS) {
  for (const [name, patch] of NEWEST_PATCHES) {
    test(`${label}: ${name}, with every record still valid, is refused before any write`, () => {
      const world = start();
      world.reset();
      const dir = newestDirectory(world);
      let intent = JSON.parse(dir.files.get('intent.json').bytes);
      patch.intent?.(intent);
      intent = buildServiceFloorHistoryIntent({ ...intent, intentFingerprint: null });
      world.putFile(dir, 'intent.json', bytesOf(intent));
      rewriteState(world, (state) => { state.intentFingerprint = intent.intentFingerprint; patch.state?.(state); });
      assertNoWrites(world, () => run(world));
    });
  }
  test(`${label}: a live floor that is not the floor the newest intent recorded is refused`, () => {
    const world = start();
    world.reset();
    const floor = buildServiceSequenceFloor({ ...liveFloor(world), committedPublicationFingerprint: sha('other publication'), floorFingerprint: null });
    const entry = world.put('floor', bytesOf(floor));
    rewriteState(world, (state) => Object.assign(state, { floorFileFacts: entry.facts, floorFingerprint: floor.floorFingerprint,
      floorRecordSha256: entry.facts.sha256 }));
    assertNoWrites(world, () => run(world));
  });
  test(`${label}: a live witness that is not the witness the newest intent recorded is refused`, () => {
    const world = start();
    world.reset();
    const witness = buildServiceFloorWitness({ ...liveWitness(world), rootBindingFingerprint: sha('other root'), witnessFingerprint: null });
    const entry = world.put('floor-witness', bytesOf(witness));
    rewriteState(world, (state) => Object.assign(state, { witnessFileFacts: entry.facts, witnessFingerprint: witness.witnessFingerprint,
      witnessRecordSha256: entry.facts.sha256 }));
    assertNoWrites(world, () => run(world));
  });
  test(`${label}: a live floor with the right fingerprint is not enough: its facts must be the recorded facts`, () => {
    const world = start();
    world.reset();
    rewriteState(world, (state) => { state.floorFileFacts = { ...state.floorFileFacts, inode: '9996' }; });
    assertNoWrites(world, () => run(world));
  });
  test(`${label}: a live witness with the right fingerprint is not enough: its facts must be the recorded facts`, () => {
    const world = start();
    world.reset();
    rewriteState(world, (state) => { state.witnessFileFacts = { ...state.witnessFileFacts, inode: '9995' }; });
    assertNoWrites(world, () => run(world));
  });
}

test('r0 is rebuilt from the independent bindings and its recorded floor/witness hashes', () => {
  for (const patch of [
    (state) => {
      state.floorFingerprint = sha('other bootstrap floor');
      const digest = sha('other bootstrap floor bytes');
      state.floorRecordSha256 = digest;
      state.floorFileFacts = { ...state.floorFileFacts, sha256: digest };
    },
    (state) => {
      state.witnessFingerprint = sha('other bootstrap witness');
      const digest = sha('other bootstrap witness bytes');
      state.witnessRecordSha256 = digest;
      state.witnessFileFacts = { ...state.witnessFileFacts, sha256: digest };
    },
  ]) {
    const world = installed();
    world.reset();
    const dir = world.dirs.get(nameOf(0));
    const state = JSON.parse(dir.files.get('state.json').bytes);
    patch(state);
    world.putFile(dir, 'state.json', bytesOf(buildServiceFloorHistoryState({ ...state, stateFingerprint: null })));
    assertNoWrites(world, () => reserveLinuxSuccessorFloor(reserveInput(world)));
  }
});

test('every historical intent and state must agree on transaction id and nonce', () => {
  for (const [, start, run] of FLOWS) {
    for (const [field, value] of [['transactionId', 'tx-other'], ['transactionNonce', '3'.repeat(32)]]) {
      const world = start();
      world.reset();
      const dir = world.dirs.get(nameOf(1, 'reserve', G1_RESERVE));
      const intent = JSON.parse(dir.files.get('intent.json').bytes);
      const activeReservation = { ...intent.intendedFloor.activeReservation, [field]: value };
      const intendedFloor = buildServiceSequenceFloor({ ...intent.intendedFloor, activeReservation, floorFingerprint: null });
      const alteredWitness = buildServiceFloorWitness({ ...intent.intendedWitness, [field]: value,
        intendedFloorFingerprint: intendedFloor.floorFingerprint, witnessFingerprint: null });
      const stableWitness = buildServiceFloorWitness({ ...intent.stableWitness,
        currentFloorFingerprint: intendedFloor.floorFingerprint, witnessFingerprint: null });
      const alteredIntent = buildServiceFloorHistoryIntent({ ...intent, [field]: value, intendedFloor,
        intendedWitness: alteredWitness, stableWitness, intentFingerprint: null });
      world.putFile(dir, 'intent.json', bytesOf(alteredIntent));
      const state = JSON.parse(dir.files.get('state.json').bytes);
      state.intentFingerprint = alteredIntent.intentFingerprint;
      world.putFile(dir, 'state.json', bytesOf(buildServiceFloorHistoryState({ ...state, stateFingerprint: null })));
      assertNoWrites(world, () => run(world));
    }
  }
});

test('a transaction nonce or id that only stringifies to a valid value is refused', () => {
  const world = installed();
  const disguise = (text) => ({ toString: () => text });
  for (const transaction of [{ ...UPDATE_RESERVE, transactionNonce: disguise(UPDATE_RESERVE.transactionNonce) },
    { ...UPDATE_RESERVE, transactionId: disguise(UPDATE_RESERVE.transactionId) }]) {
    world.reset();
    refused(() => reserveLinuxSuccessorFloor(reserveInput(world, { transaction })), { writes: 0, ambiguous: false });
    assert.equal(world.log.length, 0);
  }
});

function quiet(head) {
  return { highestReservedSequence: head.floor.highestReservedSequence, highestReservedManifestFingerprint: head.floor.highestReservedManifestFingerprint,
    committedSequence: head.floor.committedSequence, committedManifestFingerprint: head.floor.committedManifestFingerprint,
    committedPublicationFingerprint: head.floor.committedPublicationFingerprint, committedTransactionId: head.floor.committedTransactionId,
    committedTransactionNonce: head.floor.committedTransactionNonce, committedTransactionFingerprint: head.floor.committedTransactionFingerprint,
    activeReservation: null };
}

test('reserve refuses a complete extra revision whose floor is otherwise acceptable', () => {
  const world = installed();
  world.install('abandon', UPDATE_RESERVE, quiet);
  world.reset();
  assertNoWrites(world, () => reserveLinuxSuccessorFloor(reserveInput(world)));
});

test('commit refuses a complete extra revision that repeats the reservation', () => {
  const world = reserved();
  world.install('reserve', UPDATE_COMMIT, (head) => reserveFields(head, UPDATE_COMMIT, 16, MANIFEST_B));
  world.reset();
  assertNoWrites(world, () => commitLinuxSuccessorFloor(commitInput(world)));
});

test('a history directory the session reports with another owner or the identity of an old one is refused', () => {
  for (const make of [
    (world, dir) => { dir.identity = { ...dir.identity, owner: 'uid:1001' }; },
    (world, dir) => { dir.identity = structuredClone(world.dirs.get(nameOf(0)).identity); },
  ]) {
    for (const [start, run, name] of [
      [() => installed(), (world) => reserveLinuxSuccessorFloor(reserveInput(world)), nameOf(3, 'reserve', UPDATE_RESERVE)],
      [() => reserved(), (world) => commitLinuxSuccessorFloor(commitInput(world)), nameOf(4, 'commit', UPDATE_COMMIT)],
    ]) {
      const world = start();
      world.reset();
      world.afterMutation = (index) => { if (index === 1) make(world, world.dirs.get(name)); };
      refused(() => run(world), { writes: 1, ambiguous: true });
      assert.equal(world.mutations, 1);
    }
  }
});

test('a publish answer with an extra key is refused and ambiguous', () => {
  for (const method of ['publishFloorHistory', 'publishRecord']) {
    const world = installed();
    world.reset();
    const original = world.session[method];
    world.session[method] = (...args) => ({ ...original(...args), extra: 1 });
    refused(() => reserveLinuxSuccessorFloor(reserveInput(world)), { writes: method === 'publishFloorHistory' ? 1 : 2, ambiguous: true });
  }
});

test('the fake enforces the session name rules: only listed or created names are readable or writable', () => {
  const world = installed();
  assert.throws(() => world.session.readFloorHistory(nameOf(2, 'commit', G1_COMMIT), 'state.json'), /NOT_ISSUED/);
  assert.throws(() => world.session.createFloorHistory('not-a-history-name'), /NAME/);
  world.session.listFloorHistory();
  assert.equal(world.session.readFloorHistory(nameOf(2, 'commit', G1_COMMIT), 'state.json').present, true);
});

function customInstalled(reserveSequence, commitPatch) {
  const journal = g1JournalTransactions();
  const world = makeWorld();
  world.bootstrap();
  world.install('reserve', G1_RESERVE, (head) => reserveFields(head, G1_RESERVE, reserveSequence, MANIFEST_A));
  world.install('commit', G1_COMMIT, (head) => ({ ...commitFields(head, G1_COMMIT, BINDING_A), ...commitPatch }));
  world.setJournal([...journal, ...successorJournalTransactions('reserve', journal)]);
  return world;
}

test('reserve checks the committed sequence and the high-water mark independently', () => {
  for (const world of [customInstalled(15, { committedSequence: 14 }), customInstalled(16, { committedSequence: 15 })]) {
    world.reset();
    assertNoWrites(world, () => reserveLinuxSuccessorFloor(reserveInput(world)));
  }
});

test('commit checks the committed sequence of the floor it extends', () => {
  const world = customInstalled(15, { committedSequence: 14 });
  world.install('reserve', UPDATE_RESERVE, (head) => reserveFields(head, UPDATE_RESERVE, 16, MANIFEST_B));
  const journal = g1JournalTransactions();
  world.setJournal([...journal, ...successorJournalTransactions('commit', journal)]);
  world.reset();
  assertNoWrites(world, () => commitLinuxSuccessorFloor(commitInput(world)));
});

test('rejects r1 reserve and r2 commit histories with divergent high-water manifest tuples', () => {
  const otherManifest = sha('divergent G1 manifest');
  const world = customInstalled(15, { highestReservedSequence: 14, highestReservedManifestFingerprint: otherManifest,
    committedSequence: 14, committedManifestFingerprint: otherManifest });
  world.reset();
  assertNoWrites(world, () => reserveLinuxSuccessorFloor(reserveInput(world)));
});

test('binds the r1 reservation to both G1 prepared and sequence-reserved journal entries', () => {
  for (const journal of [
    g1JournalTransactions({ transactionId: 'tx-foreign' }),
    g1JournalTransactions({ releaseSequence: 14 }),
    g1JournalTransactions({ manifestFingerprint: sha('foreign G1 manifest') }),
  ]) {
    const world = installed({ journal, suffix: successorJournalTransactions('reserve', journal) });
    world.reset();
    assertNoWrites(world, () => reserveLinuxSuccessorFloor(reserveInput(world)));
  }
});

test('reserve and commit accept complete G1 prefixes followed by their prepared successor journal suffixes', () => {
  for (const extraActivation of [false, true]) {
    const journal = g1JournalTransactions({ extraActivation });
    assert.equal(journal.length, extraActivation ? 38 : 35);
    const reserveSuffix = successorJournalTransactions('reserve', journal);
    const world = installed({ journal, suffix: reserveSuffix });
    world.reset();
    assert.doesNotThrow(() => reserveLinuxSuccessorFloor(reserveInput(world, {
      transaction: { transactionId: reserveSuffix[0].transactionId,
        transactionNonce: reserveSuffix[0].transactionNonce,
        transactionFingerprint: reserveSuffix[0].transactionFingerprint },
    })));
    assert.equal(world.mutations, 6);

    const commitSuffix = successorJournalTransactions('commit', journal);
    world.setJournal([...journal, ...commitSuffix]);
    world.reset();
    assert.doesNotThrow(() => commitLinuxSuccessorFloor(commitInput(world, {
      transaction: { transactionId: commitSuffix[7].transactionId,
        transactionNonce: commitSuffix[7].transactionNonce,
        transactionFingerprint: commitSuffix[7].transactionFingerprint },
    })));
    assert.equal(world.mutations, 6);
  }
});

test('rejects an abbreviated G1 journal and identity changes anywhere in its full prefix', () => {
  const abbreviated = installed({ journal: [G1_PREPARED, G1_SEQUENCE_RESERVED], suffix: [] });
  abbreviated.reset();
  assertNoWrites(abbreviated, () => reserveLinuxSuccessorFloor(reserveInput(abbreviated)));

  const changedIdentity = g1JournalTransactions();
  changedIdentity[10] = buildServiceTransaction({ ...changedIdentity[10], transactionId: 'tx-foreign',
    transactionNonce: '3'.repeat(32), previousJournalFingerprint: changedIdentity[9].transactionFingerprint });
  for (let index = 11; index < changedIdentity.length; index += 1) {
    changedIdentity[index] = buildServiceTransaction({ ...changedIdentity[index],
      previousJournalFingerprint: changedIdentity[index - 1].transactionFingerprint });
  }
  const changed = installed({ journal: changedIdentity,
    suffix: successorJournalTransactions('reserve', changedIdentity) });
  changed.reset();
  assertNoWrites(changed, () => reserveLinuxSuccessorFloor(reserveInput(changed)));
});

test('binds each floor revision to its exact successor action boundary and transaction', () => {
  const g1 = g1JournalTransactions();
  const reserveSuffix = successorJournalTransactions('reserve', g1);
  const commitSuffix = successorJournalTransactions('commit', g1);
  const reserveWorld = installed({ journal: g1, suffix: commitSuffix });
  reserveWorld.reset();
  assertNoWrites(reserveWorld, () => reserveLinuxSuccessorFloor(reserveInput(reserveWorld)));

  const wrongReserveTransaction = installed({ journal: g1, suffix: reserveSuffix });
  wrongReserveTransaction.reset();
  assertNoWrites(wrongReserveTransaction, () => reserveLinuxSuccessorFloor(reserveInput(wrongReserveTransaction, {
    transaction: UPDATE_COMMIT,
  })));

  const commitWorld = reserved();
  commitWorld.setJournal([...g1, ...reserveSuffix]);
  commitWorld.reset();
  assertNoWrites(commitWorld, () => commitLinuxSuccessorFloor(commitInput(commitWorld)));

  const wrongCommitTransaction = reserved();
  wrongCommitTransaction.reset();
  assertNoWrites(wrongCommitTransaction, () => commitLinuxSuccessorFloor(commitInput(wrongCommitTransaction, {
    transaction: UPDATE_RESERVE,
  })));
});

test('rejects a correctly rehashed reservation observation with a false canonical reserve proof', () => {
  const g1 = g1JournalTransactions();
  const suffix = successorJournalTransactions('commit', g1, { reserveEvidence: sha('false reserved proof') });
  const world = reservedForSuffix(g1, suffix);
  world.reset();
  assertNoWrites(world, () => commitLinuxSuccessorFloor(commitInput(world, {
    transaction: transactionOf(suffix[7]),
  })));
});

test('rejects a prepared reference slot that does not match the protected G1 reference record', () => {
  const g1 = g1JournalTransactions();
  const suffix = successorJournalTransactions('commit', g1, { referencesPatch: { current: {
    generation: 1, transactionId: g1.at(-1).transactionId, transactionNonce: g1.at(-1).transactionNonce,
    bindingFingerprint: sha('unrelated reference binding'),
  } } });
  const world = reservedForSuffix(g1, suffix);
  world.reset();
  assertNoWrites(world, () => commitLinuxSuccessorFloor(commitInput(world, {
    transaction: transactionOf(suffix[7]),
  })));
});

test('rejects a validly fingerprinted publication that reuses the G1 target inode', () => {
  const reusedTarget = buildServiceArtifactBinding({ ...SUCCESSOR_PUBLICATION,
    directoryIdentity: G1_DESTINATION,
    directoryIdentityFingerprint: serviceNativeIdentityFingerprint(G1_DESTINATION, 'linux', 'service-release-directory'),
    bindingFingerprint: null }, 'linux');
  const g1 = g1JournalTransactions();
  const suffix = successorJournalTransactions('commit', g1, { publication: reusedTarget });
  const world = reservedForSuffix(g1, suffix);
  world.reset();
  assertNoWrites(world, () => commitLinuxSuccessorFloor(commitInput(world, {
    transaction: transactionOf(suffix[7]), publication: { bindingFingerprint: reusedTarget.bindingFingerprint,
      manifestFingerprint: reusedTarget.manifestFingerprint },
  })));
});

test('rejects a correctly rehashed prepared entry whose final proof is not derived from the G1 records', () => {
  const g1 = g1JournalTransactions();
  const valid = successorJournalTransactions('commit', g1);
  const wrongFinal = buildServiceFinalProof({ ...valid[0].plan.final, resourceProof: sha('unrelated successor resource') }, 'linux');
  const suffix = successorJournalTransactions('commit', g1, { planPatch: { final: wrongFinal } });
  const world = reservedForSuffix(g1, suffix);
  world.reset();
  assertNoWrites(world, () => commitLinuxSuccessorFloor(commitInput(world, {
    transaction: transactionOf(suffix[7]),
  })));
});

test('rejects missing, extra, reordered and altered successor suffix entries before any write', () => {
  const g1 = g1JournalTransactions();
  const suffix = successorJournalTransactions('reserve', g1);
  const variants = [suffix.slice(0, -1), [...suffix, suffix.at(-1)], [suffix[0], suffix[2], suffix[1]]];
  for (const changedSuffix of variants) {
    const world = installed({ journal: g1, suffix: changedSuffix });
    world.reset();
    assertNoWrites(world, () => reserveLinuxSuccessorFloor(reserveInput(world)));
  }

  const commitSuffix = successorJournalTransactions('commit', g1);
  const changedPublication = structuredClone(commitSuffix);
  changedPublication[6].evidence = buildServiceArtifactBinding({ ...SUCCESSOR_PUBLICATION,
    artifactFingerprint: sha('tampered published artifact'), bindingFingerprint: null }, 'linux');
  const world = reserved();
  world.setJournal([...g1, ...changedPublication]);
  world.reset();
  assertNoWrites(world, () => commitLinuxSuccessorFloor(commitInput(world)));
});

test('rejects a pending successor journal or a head that does not publish its exact tail before any write', () => {
  const pending = installed();
  pending.journal.pending = UPDATE_RESERVE.transactionFingerprint;
  pending.reset();
  assertNoWrites(pending, () => reserveLinuxSuccessorFloor(reserveInput(pending)));

  const staleHead = installed();
  const head = JSON.parse(staleHead.journal.head.bytes);
  const bytes = bytesOf(buildServiceJournalHead({ ...head, sequence: head.sequence - 1 }));
  staleHead.journal.head = { bytes, facts: staleHead.facts(bytes) };
  staleHead.reset();
  assertNoWrites(staleHead, () => reserveLinuxSuccessorFloor(reserveInput(staleHead)));
});

test('the r3 reservation preserves the r2 G1 committed tuple', () => {
  const world = reserved();
  const priorDirectory = world.dirs.get(nameOf(2, 'commit', G1_COMMIT));
  const priorState = JSON.parse(priorDirectory.files.get('state.json').bytes);
  const priorIntent = JSON.parse(priorDirectory.files.get('intent.json').bytes);
  const previous = { state: priorState, floor: priorIntent.intendedFloor, witness: priorIntent.stableWitness,
    floorFacts: priorState.floorFileFacts, witnessFacts: priorState.witnessFileFacts };
  const directory = world.dirs.get(nameOf(3, 'reserve', UPDATE_RESERVE));
  const fields = { ...reserveFields(previous, UPDATE_RESERVE, 16, MANIFEST_B), committedTransactionId: 'tx-other' };
  const records = revisionRecords({ previous, action: 'reserve', tx: UPDATE_RESERVE, fields, identity: directory.identity });
  world.putFile(directory, 'intent.json', bytesOf(records.intent));
  const witnessEntry = world.put('floor-witness', bytesOf(records.stableWitness));
  const floorEntry = world.put('floor', bytesOf(records.floor));
  const state = records.stateFor(floorEntry.facts, witnessEntry.facts);
  world.putFile(directory, 'state.json', bytesOf(state));
  world.reset();
  assertNoWrites(world, () => commitLinuxSuccessorFloor(commitInput(world)));
});
