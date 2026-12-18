// Offline consistency only. No selector, filesystem access, controller or
// service authority. The independently retained snapshot and head commitments
// cannot be derived from a journal supplied by the party under review.
import { types } from 'node:util';
import { canonicalJsonBytes, canonicalJsonHash, isHex64, parseCanonicalJsonBytes } from '../shared/strict-json.js';
import {
  LINUX_PACKAGE_PROFILE, SERVICE_LIFECYCLE_LIMITS, buildServiceJournalHead, buildServiceOldProof, buildServiceTombstone,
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
function start(tx, state) {
  const { last, first } = state;
  const generation = last.serviceGeneration + 1;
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
  const { finalFingerprint, ...previous } = last.final;
  check(hash(plan.old) === hash(buildServiceOldProof(previous, 'linux')) && plan.old.oldFingerprint === finalFingerprint);
  check(plan.beforeResource === state.resource && plan.suppressedOld === state.trial);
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
    const { serviceKey, operation, serviceGeneration, transactionId, transactionNonce } = tx;
    const applicationManifestFingerprint = plan.candidate.applicationManifestFingerprint;
    const { configuration, configurationFingerprint, roles, rolesFingerprint, platformState } = state.manifest;
    const shared = { ...baseline, serviceKey, serviceGeneration, applicationManifestFingerprint,
      shawlManifestFingerprint: null, rolesFingerprint, configurationFingerprint, platformState };
    state.nextResource = buildServiceResourceProof({ ...shared, operation, transactionId, transactionNonce,
      predecessorResourceProof: plan.old.resourceProof, platformResourceFingerprint: plan.afterResource });
    state.nextManifest = buildServiceManifest({ ...shared, configuration, roles,
      predecessorManifestFingerprint: plan.old.manifestFingerprint, resourceProof: state.nextResource.resourceProof });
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
    'anchorFingerprint','plan','ordinal','action','substep','evidence','floor','references','tombstoneFingerprint',
    'previousJournalFingerprint','transactionFingerprint']);
  const { transactionFingerprint, ...body } = entry;
  check(entry.schemaVersion === 4 && entry.kind === 'service-lifecycle-transaction' && entry.profile === profile &&
    entry.anchorFingerprint === state.anchor && entry.serviceKey === state.first.serviceKey &&
    entry.previousJournalFingerprint === state.tail.transactionFingerprint && hash(body) === transactionFingerprint);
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

// Both arguments are canonical bytes. The second is the independent retained
// commitment, not an optional caller override or a request to repair the head.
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
    // before either value leaves this function.
    const projected = projectReferences(state, references, firstReferences);
    if (entries.length !== published) advance(entries[published], state);
    return { result, references: projected };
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
// may already hold the next record. A later reader must derive both candidates
// for that one step from the pending commitment. Never loosen this comparison.
export function projectLinuxSuccessorReferences(documentBytes, retainedBytes) {
  return replay(documentBytes, retainedBytes).references;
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
