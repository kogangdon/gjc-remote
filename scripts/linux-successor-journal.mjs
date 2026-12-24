// Offline consistency only. No selector, filesystem access, controller or
// service authority. The independently retained snapshot and head commitments
// cannot be derived from a journal supplied by the party under review.
import { types } from 'node:util';
import { canonicalJsonBytes, canonicalJsonHash, isHex64, parseCanonicalJsonBytes } from '../shared/strict-json.js';
import {
  LINUX_PACKAGE_PROFILE, SERVICE_LIFECYCLE_LIMITS, buildServiceCandidateProof, buildServiceFinalProof,
  buildServiceJournalHead, buildServiceOldProof, buildServiceTombstone,
  validateServiceArtifactBinding, validateServiceCandidateProof, validateServiceFinalProof,
  buildServiceManifest, buildServiceResourceProof, serviceKeyForTarget, validateServiceJournalHead, validateServiceStartupProof,
} from '../shared/service-lifecycle-envelope.js';
import { validateFirstInstallSnapshot } from './linux-first-install-snapshot.mjs';

const limits = { maxBytes: 16 << 20, maxDepth: 48, maxNodes: 500000 };
const hash = value => canonicalJsonHash(value, limits);
const profile = 'linux-daemon-successor-v1';
const common = ['unlink-enable', 'suppress-old', 'reload-old', 'stop-old', 'prove-quiescence'];
const acquire = ['reserve', 'publish-release', 'commit-floor', 'verify-publications', 'protect-provisional'];
const activate = ['publish-trial', 'reload-trial', 'start-trial', 'observe-startup',
  'arm-restart', 'reload-restart', 'enable', 'reload-enabled'];
const removePrevious = ['remove-previous-manifest', 'remove-previous-resource'];
const commit = ['retain-old-resource', 'retain-old-manifest', 'publish-current-resource',
  'publish-current-manifest', 'promote-references'];
const remove = ['publish-tombstone', 'remove-dropin', 'remove-directory', 'reload-removed',
  'verify-instance-absent', 'remove-startup'];
const release = ['remove-current-manifest', 'remove-current-resource', 'release-references'];
const orders = {
  update: [...acquire, ...common, ...activate, ...commit],
  rollback: ['verify-publications', ...common, ...activate, ...removePrevious, ...commit],
  direct: [...common, ...remove, ...release],
  uninstall: [...common, ...remove, ...removePrevious, ...release],
};
const phases = ['intent', 'action', 'observed'];
const baseline = { platform: 'linux', architecture: 'x64', component: 'daemon' };

function check(condition) {
  if (!condition) throw new Error('LINUX_SUCCESSOR_JOURNAL_INVALID');
}
function exact(value, keys) {
  check(value !== null && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)));
}
const typedArray = Object.getPrototypeOf(Uint8Array.prototype);
const bufferOf = Object.getOwnPropertyDescriptor(typedArray, 'buffer').get;
const lengthOf = Object.getOwnPropertyDescriptor(typedArray, 'byteLength').get;
// Read through the intrinsic accessors so instance properties cannot hide a
// shared buffer or a different length. Every caller works on this copy only.
function owned(bytes) {
  check(!types.isProxy(bytes) && Buffer.isBuffer(bytes) && !types.isSharedArrayBuffer(bufferOf.call(bytes)));
  const length = lengthOf.call(bytes);
  check(length > 0 && length <= limits.maxBytes);
  const copy = Buffer.alloc(length);
  copy.set(bytes);
  return copy;
}
function parse(bytes) {
  return parseCanonicalJsonBytes(owned(bytes), limits);
}
function slot(tx, publication) {
  return { generation: tx.serviceGeneration, transactionId: tx.transactionId,
    transactionNonce: tx.transactionNonce, bindingFingerprint: publication.bindingFingerprint };
}
function headFor(entry, sequence) {
  const { serviceKey, serviceGeneration, transactionId, transactionNonce, transactionFingerprint, previousJournalFingerprint } = entry;
  return buildServiceJournalHead({ ...baseline, serviceKey, serviceGeneration, sequence, transactionId,
    transactionNonce, transactionFingerprint, previousJournalFingerprint });
}
// The plan fields that the history alone determines. A generator derives a plan
// from these and the checker compares a supplied plan with the same values.
function derived(state) {
  const { finalFingerprint, ...previous } = state.last.final;
  return { generation: state.last.serviceGeneration + 1, old: buildServiceOldProof(previous, 'linux'), finalFingerprint,
    beforeResource: state.resource, suppressedOld: state.trial };
}
// The service records a release transaction publishes, from its plan and the
// current manifest. Shared by the checker and by the plan generator.
function successorRecords(state, tx) {
  const { serviceKey, operation, serviceGeneration, transactionId, transactionNonce, plan } = tx;
  const applicationManifestFingerprint = plan.candidate.applicationManifestFingerprint;
  const { configuration, configurationFingerprint, roles, rolesFingerprint, platformState } = state.manifest;
  const shared = { ...baseline, serviceKey, serviceGeneration, applicationManifestFingerprint,
    shawlManifestFingerprint: null, rolesFingerprint, configurationFingerprint, platformState };
  const resource = buildServiceResourceProof({ ...shared, operation, transactionId, transactionNonce,
    predecessorResourceProof: plan.old.resourceProof, platformResourceFingerprint: plan.afterResource });
  const manifest = buildServiceManifest({ ...shared, configuration, roles,
    predecessorManifestFingerprint: plan.old.manifestFingerprint, resourceProof: resource.resourceProof });
  return { resource, manifest };
}
function start(tx, state) {
  const { first } = state;
  const generation = state.last.serviceGeneration + 1;
  const direct = generation === 2 && tx.operation === 'uninstall';
  const expected = direct ? 'uninstall' : ['update', 'rollback', 'uninstall'][generation - 2];
  check(!state.removed && expected !== undefined && tx.operation === expected && tx.serviceGeneration === generation);
  // Even an unpublished prepared entry must be representable by a legal head.
  headFor(tx, state.sequence + 1);
  check(!state.ids.has(tx.transactionId) && !state.nonces.has(tx.transactionNonce));
  state.ids.add(tx.transactionId);
  state.nonces.add(tx.transactionNonce);
  exact(tx.plan, ['old', 'candidate', 'final', 'beforeResource', 'suppressedOld', 'suppressedCandidate',
    'afterResource', 'authorityFingerprint']);
  const plan = tx.plan;
  const base = derived(state);
  check(hash(plan.old) === hash(base.old) && plan.old.oldFingerprint === base.finalFingerprint);
  check(plan.beforeResource === base.beforeResource && plan.suppressedOld === base.suppressedOld);
  check(isHex64(plan.authorityFingerprint) && !state.approvals.has(plan.authorityFingerprint));
  state.approvals.add(plan.authorityFingerprint);
  validateServiceCandidateProof(plan.candidate, 'linux');
  validateServiceFinalProof(plan.final, 'linux');
  if (expected === 'uninstall') {
    check(plan.candidate.disposition === 'none' && plan.final.disposition === 'absent' &&
      plan.suppressedCandidate === null && plan.afterResource === null);
  } else {
    check(plan.candidate.disposition === 'release' && plan.final.disposition === 'stable' &&
      plan.final.serviceGeneration === generation && plan.candidate.applicationManifestFingerprint === plan.final.applicationManifestFingerprint &&
      plan.candidate.shawlManifestFingerprint === null && plan.final.shawlManifestFingerprint === null &&
      isHex64(plan.suppressedCandidate) && isHex64(plan.afterResource) &&
      new Set([state.resource, plan.suppressedOld, plan.suppressedCandidate, plan.afterResource]).size === 4);
    if (expected === 'update') {
      check(plan.candidate.releaseSequence === 16 && plan.candidate.applicationManifestFingerprint !== first.candidate.applicationManifestFingerprint &&
        plan.candidate.releaseTreeFingerprint !== first.candidate.releaseTreeFingerprint &&
        plan.candidate.compatibilityFingerprint === first.candidate.compatibilityFingerprint);
    } else {
      check(hash(plan.candidate) === hash(first.candidate) && plan.afterResource === first.transition.expectedAfterResourceFingerprint &&
        plan.suppressedCandidate === first.transition.platformResourceFingerprint);
      check(hash(state.refs.previous) === hash(slot(first, state.original)));
    }
    const records = successorRecords(state, tx);
    state.nextResource = records.resource;
    state.nextManifest = records.manifest;
    check(plan.final.resourceProof === state.nextResource.resourceProof &&
      plan.final.manifestFingerprint === state.nextManifest.manifestFingerprint);
  }
  state.actions = orders[direct ? 'direct' : expected];
  state.transaction = tx;
  state.ordinal = 0;
  state.intent = null;
  state.publication = expected === 'rollback' ? state.original : null;
}

function observe(entry, state) {
  const { plan, action, evidence } = entry;
  const { refs } = state;
  switch (action) {
    case 'reserve':
      check(state.floor === 15 && evidence === hash({ previousFloor: state.initialFloor,
        transaction: state.transaction.transactionFingerprint, candidate: plan.candidate.candidateFingerprint, sequence: 16 }));
      state.reservation = evidence;
      break;
    case 'publish-release': {
      validateServiceArtifactBinding(evidence, 'linux');
      check(evidence.schemaVersion === 1 && evidence.artifactKind === 'application' &&
        evidence.manifestFingerprint === plan.candidate.applicationManifestFingerprint &&
        evidence.treeFingerprint === plan.candidate.releaseTreeFingerprint &&
        evidence.artifactFingerprint !== state.original.artifactFingerprint &&
        evidence.directoryIdentity.owner === 'uid:0' && state.reservation !== null);
      for (const identity of [state.original.directoryIdentity, state.destination]) {
        check(evidence.directoryIdentity.device === identity.device && evidence.directoryIdentity.inode !== identity.inode);
      }
      state.publication = evidence;
      state.successorBinding = evidence;
      break;
    }
    case 'commit-floor':
      check(state.reservation !== null && evidence === hash({ reservation: state.reservation,
        binding: state.publication.bindingFingerprint, sequence: 16 }));
      state.reservation = null;
      state.floor = 16;
      break;
    case 'verify-publications':
      check(evidence === hash({ current: refs.current.bindingFingerprint, candidate: state.publication.bindingFingerprint,
        transaction: state.transaction.transactionFingerprint }));
      break;
    case 'protect-provisional':
      refs.provisional = slot(entry, state.publication);
      check(evidence === refs.provisional.bindingFingerprint);
      break;
    case 'publish-tombstone': {
      const tombstone = buildServiceTombstone({ ...baseline, serviceKey: entry.serviceKey, serviceGeneration: entry.serviceGeneration,
        transactionId: entry.transactionId, transactionFingerprint: state.intent, resourceProof: plan.old.resourceProof,
        currentManifestFingerprint: plan.old.manifestFingerprint, applicationSequenceFloor: state.floor, shawlSequenceFloor: null });
      check(hash(evidence) === hash(tombstone));
      state.tombstone = tombstone.tombstoneFingerprint;
      break;
    }
    case 'start-trial':
      exact(evidence, ['startBoundaryMs', 'processEpochFingerprint']);
      check(Number.isSafeInteger(evidence.startBoundaryMs) && evidence.startBoundaryMs > state.startup.observedAtMs &&
        Number.isSafeInteger(evidence.startBoundaryMs + SERVICE_LIFECYCLE_LIMITS.startupWindowMs) &&
        isHex64(evidence.processEpochFingerprint) && !state.epochs.has(evidence.processEpochFingerprint));
      state.epochs.add(evidence.processEpochFingerprint);
      state.start = evidence;
      break;
    case 'observe-startup':
      validateServiceStartupProof(evidence);
      check(evidence.component === 'daemon' && evidence.platform === 'linux' && evidence.architecture === 'x64' &&
        evidence.serviceKey === entry.serviceKey && evidence.transactionId === entry.transactionId &&
        evidence.serviceGeneration === entry.serviceGeneration && evidence.resourceProof === plan.final.resourceProof &&
        evidence.applicationManifestFingerprint === plan.final.applicationManifestFingerprint &&
        evidence.bootFingerprint === state.startup.bootFingerprint && evidence.startBoundaryMs === state.start.startBoundaryMs &&
        evidence.processEpochFingerprint === state.start.processEpochFingerprint &&
        !state.applications.has(evidence.applicationEvidenceFingerprint) &&
        !state.platforms.has(evidence.platformEvidenceFingerprint));
      state.applications.add(evidence.applicationEvidenceFingerprint);
      state.platforms.add(evidence.platformEvidenceFingerprint);
      state.startup = evidence;
      break;
    case 'remove-startup': check(evidence === state.startup.startupProof); break;
    case 'remove-previous-manifest': check(evidence === state.previous.manifestFingerprint); break;
    case 'remove-previous-resource': check(evidence === state.previous.resourceProof); break;
    case 'remove-current-manifest':
    case 'retain-old-manifest': check(evidence === plan.old.manifestFingerprint); break;
    case 'remove-current-resource':
    case 'retain-old-resource': check(evidence === plan.old.resourceProof); break;
    case 'publish-current-resource': check(hash(evidence) === hash(state.nextResource)); break;
    case 'publish-current-manifest':
      check(hash(evidence) === hash(state.nextManifest));
      state.previous = state.manifest;
      state.manifest = evidence;
      break;
    case 'promote-references':
      refs.previous = refs.current;
      refs.current = slot(entry, state.publication);
      refs.provisional = null;
      check(evidence === hash(refs));
      break;
    case 'release-references':
      check(state.tombstone !== null && evidence === state.tombstone);
      refs.current = null;
      refs.previous = null;
      break;
    case 'suppress-old': check(evidence === plan.suppressedOld); break;
    case 'publish-trial': check(evidence === plan.suppressedCandidate); break;
    case 'reload-enabled': check(evidence === plan.afterResource); break;
    case 'unlink-enable': case 'reload-old': case 'stop-old': case 'prove-quiescence':
    case 'reload-trial': case 'arm-restart': case 'reload-restart': case 'enable':
    case 'remove-dropin': case 'remove-directory': case 'reload-removed': case 'verify-instance-absent':
      check(isHex64(evidence)); // Separate physical observations, not authorizations.
      break;
    default: check(false);
  }
}

function advance(entry, state) {
  exact(entry, ['schemaVersion','kind','profile','serviceKey','serviceGeneration','operation','transactionId','transactionNonce',
    'anchorFingerprint','plan','ordinal','action','substep','evidence','fenceHeadSha256','floor','references','tombstoneFingerprint',
    'previousJournalFingerprint','transactionFingerprint']);
  const { transactionFingerprint, ...body } = entry;
  check(entry.schemaVersion === 4 && entry.kind === 'service-lifecycle-transaction' && entry.profile === profile &&
    entry.anchorFingerprint === state.anchor && entry.serviceKey === state.first.serviceKey &&
    entry.previousJournalFingerprint === state.tail.transactionFingerprint && isHex64(entry.fenceHeadSha256) &&
    !state.fenceHeads.has(entry.fenceHeadSha256) && hash(body) === transactionFingerprint);
  state.fenceHeads.add(entry.fenceHeadSha256);
  if (!state.transaction) start(entry, state);
  const current = state.transaction;
  check(entry.transactionId === current.transactionId && entry.transactionNonce === current.transactionNonce &&
    entry.serviceGeneration === current.serviceGeneration && entry.operation === current.operation &&
    hash(entry.plan) === hash(current.plan) && entry.ordinal === state.ordinal);
  const position = state.ordinal - 1;
  const committed = position === state.actions.length * 3;
  if (position === -1 || committed) {
    check(entry.action === (committed ? 'committed' : 'prepared') && entry.substep === (committed ? 'observed' : 'none') && entry.evidence === null);
  } else {
    check(entry.action === state.actions[Math.floor(position / 3)] && entry.substep === phases[position % 3]);
    if (entry.substep === 'observed') observe(entry, state);
    else {
      check(entry.evidence === null);
      if (entry.substep === 'intent') state.intent = transactionFingerprint;
    }
  }
  check(entry.floor === state.floor && hash(entry.references) === hash(state.refs) && entry.tombstoneFingerprint === state.tombstone);
  state.tail = entry;
  state.sequence++;
  state.ordinal++;
  if (committed) {
    state.removed = entry.operation === 'uninstall';
    state.last = { final: entry.plan.final, serviceGeneration: entry.serviceGeneration };
    state.resource = entry.plan.afterResource;
    state.trial = entry.plan.suppressedCandidate;
    state.transaction = null;
  }
}

// Both arguments are canonical bytes. For every exported checker the second is
// the independent retained commitment, not an optional caller override or a
// request to repair the head. The generators below replay a proposal a second
// time against that same commitment with only the pending digest replaced by
// the entry they just produced; that second replay checks the proposal and is
// no evidence about the commitment.
function replay(documentBytes, retainedBytes) {
  try {
    const retained = parse(retainedBytes);
    exact(retained, ['anchorFingerprint','headFingerprint','pendingFingerprint']);
    const { anchor, head, entries } = exactDocument(parse(documentBytes));
    exact(anchor, ['machine','boot','installation','collector','physicalFingerprint','snapshot']);
    check(hash(anchor) === retained.anchorFingerprint && isHex64(anchor.physicalFingerprint) &&
      typeof anchor.machine === 'string' && /^[a-f0-9]{32}$/.test(anchor.machine) &&
      typeof anchor.boot === 'string' && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(anchor.boot) && isHex64(anchor.collector));
    const installation = anchor.installation;
    exact(installation, ['serviceKey', 'roles', 'configuration', 'treeFingerprint', 'templateSha256']);
    const { serviceKey, roles, configuration, treeFingerprint, templateSha256 } = installation;
    check(serviceKey === serviceKeyForTarget({ component: 'daemon', hostId: 'gjc-first-install-daemon' }) &&
      isHex64(treeFingerprint) && isHex64(templateSha256));
    const origin = validateFirstInstallSnapshot(anchor.snapshot, {
      subjects: { serviceKey, roles, configuration }, release: { treeFingerprint }, template: { staged: { sha256: templateSha256 } },
    },
      { collectors: { management: anchor.collector }, evidenceProfile: LINUX_PACKAGE_PROFILE }, anchor.boot);
    const { committed, journal, manifest, resource, references } = origin;
    check((journal.length === 35 || journal.length === 38) && committed.substep === 'observed' &&
      origin.startup.bootFingerprint === hash({ kind: 'linux-boot/v1', bootId: `linux:${anchor.boot}` }) &&
      resource.platformState.phase === 'final' && committed.transition.platformState.phase === 'trial' &&
      committed.transition.platformResourceFingerprint !== resource.platformResourceFingerprint &&
      committed.transition.expectedAfterResourceFingerprint === resource.platformResourceFingerprint);
    validateServiceJournalHead(head);
    const published = head.sequence - journal.length;
    check(Array.isArray(entries) && entries.length <= 256 && published >= 0 && published <= entries.length && entries.length - published <= 1);
    const original = references.current.artifacts[0];
    const state = { anchor: retained.anchorFingerprint, first: committed, last: committed, tail: committed, original, manifest,
      successorBinding: null,
      sequence: journal.length, startup: origin.startup, epochs: new Set([origin.startup.processEpochFingerprint]),
      applications: new Set([origin.startup.applicationEvidenceFingerprint]),
      platforms: new Set([origin.startup.platformEvidenceFingerprint]),
      trial: committed.transition.platformResourceFingerprint, destination: origin.destinationRootIdentity,
      initialFloor: origin.applicationFloor.floorFingerprint, reservation: null,
      resource: resource.platformResourceFingerprint, floor: 15, tombstone: null, removed: false,
      ids: new Set([committed.transactionId]), nonces: new Set([committed.transactionNonce]), approvals: new Set(),
      fenceHeads: new Set(),
      refs: { current: slot(committed, original), previous: null, provisional: null } };
    const firstReferences = hash(state.refs);
    for (let i = 0; i < published; i++) advance(entries[i], state);
    check(hash(headFor(state.tail, head.sequence)) === hash(head) && head.headFingerprint === retained.headFingerprint);
    const pending = entries[published] ?? null;
    check((pending === null ? null : pending.transactionFingerprint) === retained.pendingFingerprint);
    const result = Object.freeze({ scope: 'offline-consistency', generation: head.serviceGeneration, floor: state.floor,
      removed: state.removed, pending: pending !== null, committed: state.transaction === undefined || state.transaction === null });
    // Do not let an unacknowledged publication, promotion or removal change
    // the projected reference bytes. Still validate the complete pending entry
    // before anything leaves this function.
    const projected = projectReferences(state, references, firstReferences);
    if (entries.length !== published) advance(entries[published], state);
    return { result, references: projected, state, anchor, head, entries, pending: pending !== null };
  } catch {
    throw new Error('LINUX_SUCCESSOR_JOURNAL_INVALID');
  }
}

export function inspectLinuxSuccessorJournal(documentBytes, retainedBytes) {
  return replay(documentBytes, retainedBytes).result;
}

// Derive the format from the reference state itself: any change away from
// the G1 slots, in any future step order, leaves the original V1 record.
function projectReferences(state, g1Record, firstReferences) {
  if (hash(state.refs) === firstReferences) return canonicalJsonBytes(g1Record, limits);
  const template = g1Record.current.artifacts[1];
  function project(label) {
    if (label === null) return null;
    const { generation, transactionId, transactionNonce, bindingFingerprint } = label;
    const application = bindingFingerprint === state.original.bindingFingerprint ? state.original : state.successorBinding;
    check(application !== null && bindingFingerprint === application.bindingFingerprint);
    const body = { serviceGeneration: generation, transactionId, transactionNonce, artifacts: [application, template] };
    return { ...body, slotFingerprint: hash(body) };
  }
  const { current, previous, provisional } = state.refs;
  const body = {
    schemaVersion: 4, kind: 'service-reference-record', profile, anchorFingerprint: state.anchor,
    ...baseline, serviceKey: state.first.serviceKey,
    serviceGeneration: current === null ? state.tail.serviceGeneration : current.generation,
    current: project(current), previous: project(previous), provisional: project(provisional),
  };
  return canonicalJsonBytes({ ...body, referenceRecordFingerprint: hash(body) }, limits);
}

// Private data codec, not a store receipt. Only canonical evidence bytes
// cross the boundary. Replaying a different anchor requires a new projection.
//
// The projection is the LOGICAL record the journal has acknowledged up to the
// published head. It is not an observation of the reference file. Both agree
// only while no reference-changing step is in flight: once that step's action
// entry is the head, or its observed entry is the single pending one, the file
// may already hold the next record. A reader in this profile refuses that
// case. Deriving both candidates from the pending commitment is a requirement
// for a future store reader, which must not loosen this comparison.
export function projectLinuxSuccessorReferences(documentBytes, retainedBytes) {
  return replay(documentBytes, retainedBytes).references;
}

// Project the exact reference record after the next checker-determined
// reference transition. This is a pure projection for a controller that must
// compare the current CONTROL bytes and perform the corresponding CAS; it does
// not append an entry or supply evidence to the journal.
export function projectLinuxSuccessorReferencesAfterStep(documentBytes, retainedBytes) {
  try {
    const replayed = replay(documentBytes, retainedBytes);
    const step = position(replayed);
    check(step !== null && step.substep === 'observed' && step.expected !== null &&
      ['protect-provisional', 'promote-references', 'release-references'].includes(step.action));
    const { state } = replayed;
    const transaction = state.transaction;
    observe({ serviceGeneration: transaction.serviceGeneration, transactionId: transaction.transactionId,
      transactionNonce: transaction.transactionNonce, action: step.action, evidence: step.expected }, state);
    const firstReferences = hash({ current: slot(state.first, state.original), previous: null, provisional: null });
    return projectReferences(state, replayed.anchor.snapshot.records.references.value, firstReferences);
  } catch (error) {
    refused(error);
  }
}

export function checkLinuxSuccessorReferences(documentBytes, retainedBytes, candidateBytes) {
  const expected = projectLinuxSuccessorReferences(documentBytes, retainedBytes);
  try {
    check(expected.equals(owned(candidateBytes)));
  } catch {
    throw new Error('LINUX_SUCCESSOR_JOURNAL_INVALID');
  }
}

function exactDocument(value) {
  exact(value, ['anchor','head','entries']);
  return value;
}

// --- Generation. Pure functions over the same canonical bytes. They decide
// nothing the checker does not already decide: a document returned by plan or
// append has been replayed by the checker above with its new entry. Two values
// leave this module without a replay of their own. A head is built by the
// function the checker itself uses to verify a head, from an entry that was
// replayed as pending. The expected evidence of the next step restates the
// checker's rule for that step; the checker compares the observation itself
// when the observed entry is appended. These functions perform no effect, hold
// no authority, and a generated entry is only a proposal until a store has
// published it and an independent head commitment covers it.

// A generator fails closed with the one module error. A reference error is a
// defect of this file, never a refusal, and must not be reported as one.
function refused(error) {
  if (error instanceof ReferenceError) throw error;
  throw new Error('LINUX_SUCCESSOR_JOURNAL_INVALID');
}

// Evidence that the history alone determines for the step whose observed entry
// comes next. Null where the evidence is a separate physical observation or a
// record the caller must supply.
function determined(state, action) {
  const { plan } = state.transaction;
  const { refs } = state;
  switch (action) {
    case 'reserve': return hash({ previousFloor: state.initialFloor,
      transaction: state.transaction.transactionFingerprint, candidate: plan.candidate.candidateFingerprint, sequence: 16 });
    case 'commit-floor': return hash({ reservation: state.reservation, binding: state.publication.bindingFingerprint, sequence: 16 });
    case 'verify-publications': return hash({ current: refs.current.bindingFingerprint,
      candidate: state.publication.bindingFingerprint, transaction: state.transaction.transactionFingerprint });
    case 'protect-provisional': return state.publication.bindingFingerprint;
    case 'promote-references': return hash({ current: slot(state.transaction, state.publication), previous: refs.current, provisional: null });
    case 'publish-tombstone': return buildServiceTombstone({ ...baseline, serviceKey: state.transaction.serviceKey,
      serviceGeneration: state.transaction.serviceGeneration, transactionId: state.transaction.transactionId,
      transactionFingerprint: state.intent, resourceProof: plan.old.resourceProof,
      currentManifestFingerprint: plan.old.manifestFingerprint, applicationSequenceFloor: state.floor, shawlSequenceFloor: null });
    case 'release-references': return state.tombstone;
    case 'remove-startup': return state.startup.startupProof;
    case 'remove-previous-manifest': return state.previous.manifestFingerprint;
    case 'remove-previous-resource': return state.previous.resourceProof;
    case 'remove-current-manifest': case 'retain-old-manifest': return plan.old.manifestFingerprint;
    case 'remove-current-resource': case 'retain-old-resource': return plan.old.resourceProof;
    case 'publish-current-resource': return state.nextResource;
    case 'publish-current-manifest': return state.nextManifest;
    case 'suppress-old': return plan.suppressedOld;
    case 'publish-trial': return plan.suppressedCandidate;
    case 'reload-enabled': return plan.afterResource;
    default: return null;
  }
}

// The entry that must come next, or null when no transaction is open. Refuses
// a document that already has an unpublished entry.
function position(replayed) {
  check(!replayed.pending);
  const { state } = replayed;
  if (!state.transaction) return null;
  const index = state.ordinal - 1;
  const { operation, serviceGeneration, transactionId, transactionNonce } = state.transaction;
  const identity = { operation, serviceGeneration, transactionId, transactionNonce, ordinal: state.ordinal };
  if (index === state.actions.length * 3) return { ...identity, action: 'committed', substep: 'observed', expected: null };
  const action = state.actions[Math.floor(index / 3)];
  const substep = phases[index % 3];
  return { ...identity, action, substep, expected: substep === 'observed' ? determined(state, action) : null };
}

export function nextLinuxSuccessorStep(documentBytes, retainedBytes) {
  try {
    const step = position(replay(documentBytes, retainedBytes));
    return step === null ? null : Object.freeze(structuredClone(step));
  } catch (error) {
    refused(error);
  }
}

// The first entry of the next transaction, with its complete plan. The caller
// names the operation and supplies the transaction ID and nonce, the
// authorization commitment and, for an update, the new release and its two
// manager-resource digests. The checker bounds every one of them: the
// operation by the generation, the release's compatibility digest by G1. A
// rollback takes its release from G1; an uninstall has none. Returns the new
// document bytes with that prepared entry pending. The caller must also supply
// the physical fence head for this entry; it is committed by the entry digest.
export function planLinuxSuccessorTransaction(documentBytes, retainedBytes, input) {
  try {
    const replayed = replay(documentBytes, retainedBytes);
    const { state } = replayed;
    // An unpublished entry, an open transaction or a removed service is not
    // refused here: the prepared entry proposed below fails the checker's own
    // replay in each of those cases.
    exact(input, ['operation', 'transactionId', 'transactionNonce', 'authorityFingerprint', 'candidate',
      'suppressedCandidate', 'afterResource', 'fenceHeadSha256']);
    const { operation, transactionId, transactionNonce, authorityFingerprint } = input;
    const base = derived(state);
    const { first } = state;
    const identity = { serviceKey: first.serviceKey, serviceGeneration: base.generation, operation, transactionId, transactionNonce };
    const fixed = { old: base.old, beforeResource: base.beforeResource, suppressedOld: base.suppressedOld, authorityFingerprint };
    let plan;
    if (operation === 'uninstall') {
      check(input.candidate === null && input.suppressedCandidate === null && input.afterResource === null);
      plan = { ...fixed, suppressedCandidate: null, afterResource: null,
        candidate: buildServiceCandidateProof({ disposition: 'none', applicationManifestFingerprint: null,
          shawlManifestFingerprint: null, releaseSequence: 0, releaseTreeFingerprint: null, compatibilityFingerprint: null }, 'linux'),
        final: buildServiceFinalProof({ disposition: 'absent', manifestFingerprint: null, resourceProof: null,
          applicationManifestFingerprint: null, shawlManifestFingerprint: null, serviceGeneration: 0,
          activation: 'disabled-not-startable' }, 'linux') };
    } else {
      let candidate, suppressedCandidate, afterResource;
      if (operation === 'rollback') {
        check(input.candidate === null && input.suppressedCandidate === null && input.afterResource === null);
        candidate = first.candidate;
        suppressedCandidate = first.transition.platformResourceFingerprint;
        afterResource = first.transition.expectedAfterResourceFingerprint;
      } else {
        // An update. Any other operation name fails the checker's replay below.
        // The release has exactly these fields: none is inherited from G1.
        exact(input.candidate, ['applicationManifestFingerprint', 'releaseTreeFingerprint', 'compatibilityFingerprint']);
        const { candidateFingerprint: ignored, ...g1 } = first.candidate;
        candidate = buildServiceCandidateProof({ ...g1, ...input.candidate, releaseSequence: 16 }, 'linux');
        ({ suppressedCandidate, afterResource } = input);
      }
      const draft = { ...fixed, candidate, suppressedCandidate, afterResource };
      const records = successorRecords(state, { ...identity, plan: draft });
      const { finalFingerprint: unused, ...g1Final } = first.final;
      plan = { ...draft, final: buildServiceFinalProof({ ...g1Final, serviceGeneration: base.generation,
        manifestFingerprint: records.manifest.manifestFingerprint, resourceProof: records.resource.resourceProof,
        applicationManifestFingerprint: candidate.applicationManifestFingerprint }, 'linux') };
    }
    return propose(replayed, parse(retainedBytes), { serviceGeneration: identity.serviceGeneration, operation,
      transactionId, transactionNonce, plan, ordinal: 0, action: 'prepared', substep: 'none', evidence: null,
      fenceHeadSha256: input.fenceHeadSha256 });
  } catch (error) {
    refused(error);
  }
}

// Build one entry, append it as the single unpublished entry and let the
// checker replay the result. Nothing is returned unless that replay accepts it.
// The commitment for that replay is the caller's own, already verified by the
// first replay, with only the pending digest set to the new entry.
function propose(replayed, retained, fields) {
  const { state, anchor, head, entries } = replayed;
  const after = predict(state, fields);
  const body = { schemaVersion: 4, kind: 'service-lifecycle-transaction', profile, serviceKey: state.first.serviceKey,
    serviceGeneration: fields.serviceGeneration, operation: fields.operation, transactionId: fields.transactionId,
    transactionNonce: fields.transactionNonce, anchorFingerprint: retained.anchorFingerprint, plan: fields.plan,
    ordinal: fields.ordinal, action: fields.action, substep: fields.substep, evidence: fields.evidence,
    fenceHeadSha256: fields.fenceHeadSha256,
    floor: after.floor, references: after.references, tombstoneFingerprint: after.tombstone,
    previousJournalFingerprint: state.tail.transactionFingerprint };
  const entry = { ...body, transactionFingerprint: hash(body) };
  const document = canonicalJsonBytes({ anchor, head, entries: [...entries, entry] }, limits);
  const commitment = canonicalJsonBytes({ ...retained, pendingFingerprint: entry.transactionFingerprint }, limits);
  replay(document, commitment);
  return document;
}

// Append the next entry of the open transaction as the single unpublished
// entry. The input is {evidence, fenceHeadSha256} for every observed step and
// {fenceHeadSha256} for an intent, an action and the final committed entry.
// Evidence is what the caller observed, also where the history fixes its value:
// nothing is filled in here, so the checker's replay compares the observation
// itself and an entry never records an observation that was not made. Returns
// the new document bytes. No head is produced.
export function appendLinuxSuccessorEntry(documentBytes, retainedBytes, input) {
  try {
    const replayed = replay(documentBytes, retainedBytes);
    const step = position(replayed);
    // A transaction is opened only by planLinuxSuccessorTransaction.
    check(step !== null);
    const { expected: unused, ...identity } = step;
    let evidence = null;
    if (step.substep === 'observed' && step.action !== 'committed') {
      exact(input, ['evidence', 'fenceHeadSha256']);
      ({ evidence } = input);
    } else {
      exact(input, ['fenceHeadSha256']);
    }
    return propose(replayed, parse(retainedBytes), { ...identity, plan: replayed.state.transaction.plan, evidence,
      fenceHeadSha256: input.fenceHeadSha256 });
  } catch (error) {
    refused(error);
  }
}

// An entry records the floor, references and tombstone that hold once its own
// step is applied. Only five observed steps change them. The checker derives
// the same values independently when the finished entry is replayed, so a
// wrong prediction here can only make a proposal fail.
function predict(state, fields) {
  const references = structuredClone(state.refs);
  let { floor, tombstone } = state;
  if (fields.substep === 'observed') {
    switch (fields.action) {
      case 'commit-floor': floor = 16; break;
      case 'protect-provisional': references.provisional = slot(fields, state.publication); break;
      case 'promote-references':
        references.previous = references.current;
        references.current = slot(fields, state.publication);
        references.provisional = null;
        break;
      case 'publish-tombstone': tombstone = fields.evidence.tombstoneFingerprint; break;
      case 'release-references': references.current = null; references.previous = null; break;
      default: break;
    }
  }
  return { floor, references, tombstone };
}

// The head that publishes the single pending entry of a document. A store
// publishes the entry first and this head second, in the same controller run
// that proposed the entry. The function cannot tell who left a pending entry:
// a recovering controller must refuse a document with a pending entry and must
// never complete it through this function.
export function headLinuxSuccessorEntry(documentBytes, retainedBytes) {
  try {
    const replayed = replay(documentBytes, retainedBytes);
    check(replayed.pending);
    return canonicalJsonBytes(headFor(replayed.entries.at(-1), replayed.head.sequence + 1), limits);
  } catch (error) {
    refused(error);
  }
}
