import { types } from 'node:util';
import {
  canonicalJsonBytes,
  canonicalJsonHash,
  isHex64,
  parseCanonicalJsonBytes,
} from '@gjc-remote/shared/strict-json';
import { validateServiceArtifactBinding } from '@gjc-remote/shared/service-lifecycle-envelope';
import { nextLinuxSuccessorStep } from '../../scripts/linux-successor-journal.mjs';
import { inspectLinuxSuccessorSource, openLinuxSuccessorSource } from './service-linux-successor-source.js';
import { publishLinuxSuccessorRelease } from './service-linux-successor-acquisition.js';
import {
  consumeLinuxSuccessorPublicationReceipt,
  inspectLinuxSuccessorPublicationForSession,
} from './service-linux-successor-session.js';
import { commitLinuxSuccessorFloor, reserveLinuxSuccessorFloor } from './service-linux-successor-floor.js';

const LIMITS = Object.freeze({ maxBytes: 16 << 20, maxDepth: 48, maxNodes: 500000 });
const CONTEXT_KEYS = Object.freeze(['request', 'authority', 'session', 'operation', 'step', 'document', 'retained',
  'publicationRevalidation']);
const STEP_KEYS = Object.freeze(['operation', 'serviceGeneration', 'transactionId', 'transactionNonce', 'ordinal',
  'action', 'substep', 'expected']);
const TYPED_ARRAY = Object.getPrototypeOf(Uint8Array.prototype);
const BUFFER_OF = Object.getOwnPropertyDescriptor(TYPED_ARRAY, 'buffer').get;
const BYTE_LENGTH_OF = Object.getOwnPropertyDescriptor(TYPED_ARRAY, 'byteLength').get;
const SESSION_METHODS = Object.freeze(['withLease', 'readJournal', 'appendEntry', 'readRecord', 'publishRecord',
  'listFloorHistory', 'readFloorBindings', 'listFloorHistoryFiles', 'createFloorHistory', 'readFloorHistory',
  'publishFloorHistory', 'removeRecord', 'close']);
const NATIVE_METHODS = Object.freeze(['open_successor_artifact_root', 'open_service_directory', 'list_service_directory',
  'begin_service_artifact_write', 'write_service_artifact_chunk', 'finish_service_artifact_write', 'seal_service_directory',
  'publish_service_directory_no_replace', 'close_service_handle']);
const OPERATIONS = Object.freeze({
  update: Object.freeze(['reserve', 'publish-release', 'commit-floor', 'verify-publications']),
  rollback: Object.freeze(['verify-publications']),
});
const HIDDEN_SESSION_KEYS = new Set(['readJournal', 'appendEntry', 'close']);
const failures = new WeakSet();

function plain(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) && !types.isProxy(value) &&
    Object.getPrototypeOf(value) === Object.prototype;
}

function dataFields(value, keys, optional = [], frozen = false) {
  if (!plain(value) || (frozen && !Object.isFrozen(value))) return null;
  const allowed = [...keys, ...optional];
  const own = Reflect.ownKeys(value);
  if (own.length < keys.length || own.length > allowed.length ||
      own.some((key) => typeof key !== 'string' || !allowed.includes(key)) || keys.some((key) => !own.includes(key))) return null;
  const result = {};
  for (const key of own) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) return null;
    result[key] = descriptor.value;
  }
  return result;
}

function ownData(value, key) {
  if (value === null || (typeof value !== 'object' && typeof value !== 'function') || types.isProxy(value)) return undefined;
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  return descriptor !== undefined && Object.hasOwn(descriptor, 'value') ? descriptor.value : undefined;
}

function failure(run) {
  const error = new Error('Linux successor release effect refused');
  error.code = 'SERVICE_LINUX_SUCCESSOR_RELEASE_EFFECT_REFUSED';
  error.writes = Number.isSafeInteger(run.writes) && run.writes >= 0 ? run.writes : 0;
  error.ambiguous = run.ambiguous === true || error.writes > 0;
  failures.add(error);
  throw error;
}

function check(run, condition) {
  if (!condition) failure(run);
}

function addWrites(run, writes) {
  if (!Number.isSafeInteger(writes) || writes < 0 || !Number.isSafeInteger(run.writes + writes)) {
    run.ambiguous = true;
    failure(run);
  }
  run.writes += writes;
}

function accountThrown(run, error) {
  const writes = ownData(error, 'writes');
  const ambiguous = ownData(error, 'ambiguous');
  if (!Number.isSafeInteger(writes) || writes < 0 || typeof ambiguous !== 'boolean') {
    run.ambiguous = true;
    return;
  }
  addWrites(run, writes);
  if (ambiguous) run.ambiguous = true;
}

function copyBytes(run, value) {
  check(run, Buffer.isBuffer(value) && !types.isProxy(value) &&
    !types.isSharedArrayBuffer(BUFFER_OF.call(value)));
  const length = BYTE_LENGTH_OF.call(value);
  check(run, length > 0 && length <= LIMITS.maxBytes);
  const copy = Buffer.alloc(length);
  copy.set(value);
  return copy;
}

const encode = (value) => canonicalJsonBytes(value, LIMITS);
const hash = (value) => canonicalJsonHash(value, LIMITS);
const parse = (bytes) => parseCanonicalJsonBytes(bytes, LIMITS);

function descriptorMatches(left, right) {
  if (left === undefined || right === undefined || left.enumerable !== right.enumerable ||
      left.configurable !== right.configurable || Object.hasOwn(left, 'value') !== Object.hasOwn(right, 'value')) return false;
  if (Object.hasOwn(left, 'value')) return left.writable === right.writable && left.value === right.value;
  return left.get === right.get && left.set === right.set;
}

function sameScopedSession(session, scoped) {
  if (!plain(scoped) || !Object.isFrozen(scoped)) return false;
  const expected = Reflect.ownKeys(session).filter((key) => !HIDDEN_SESSION_KEYS.has(key));
  const actual = Reflect.ownKeys(scoped);
  return actual.length === expected.length && expected.every((key) => actual.includes(key) &&
    descriptorMatches(Object.getOwnPropertyDescriptor(session, key), Object.getOwnPropertyDescriptor(scoped, key)));
}

function validateDependencies(operation, session, native) {
  if (!Object.hasOwn(OPERATIONS, operation) || session === null || typeof session !== 'object' ||
      types.isProxy(session) || !Object.isFrozen(session) || native === null || typeof native !== 'object' || types.isProxy(native) ||
      SESSION_METHODS.some((name) => typeof ownData(session, name) !== 'function') ||
      ownData(session, 'control') === null || typeof ownData(session, 'control') !== 'object' ||
      ownData(session, 'locks') === null || ownData(ownData(session, 'locks'), 'artifact') === null ||
      typeof ownData(ownData(session, 'locks'), 'artifact') !== 'object' ||
      ownData(session, 'roles') === null || !Object.isFrozen(ownData(session, 'roles'))) {
    throw new TypeError('invalid Linux successor release effects');
  }
  if (operation !== 'rollback') {
    try {
      if (NATIVE_METHODS.some((name) => typeof native[name] !== 'function')) {
        throw new TypeError('incomplete Linux successor artifact native surface');
      }
    } catch {
      throw new TypeError('invalid Linux successor artifact native surface');
    }
  }
}

function sameBytes(run, left, right) {
  try { check(run, encode(left).equals(encode(right))); }
  catch { failure(run); }
}

function prepareContext(run, operation, action, input, session) {
  const fields = dataFields(input, CONTEXT_KEYS, ['handoverCommit'], true);
  check(run, fields !== null && fields.operation === operation && sameScopedSession(session, fields.session));
  check(run, fields.publicationRevalidation === null || ['commit-floor', 'verify-publications'].includes(action));
  const submittedStep = dataFields(fields.step, STEP_KEYS, [], true);
  check(run, submittedStep !== null);
  const documentBytes = copyBytes(run, fields.document);
  const retainedBytes = copyBytes(run, fields.retained);
  let document;
  let next;
  try {
    document = parse(documentBytes);
    next = nextLinuxSuccessorStep(documentBytes, retainedBytes);
  } catch { failure(run); }
  check(run, Array.isArray(document.entries) && next !== null && next.operation === operation &&
    next.action === action && next.substep === 'observed');
  sameBytes(run, submittedStep, next);
  const actionEntry = document.entries.at(-1);
  check(run, actionEntry?.operation === operation && actionEntry.action === action && actionEntry.substep === 'action' &&
    actionEntry.transactionId === next.transactionId && actionEntry.transactionNonce === next.transactionNonce);
  const preparedEntries = document.entries.filter((entry) => entry.operation === operation && entry.action === 'prepared' &&
    entry.substep === 'none' && entry.transactionId === next.transactionId && entry.transactionNonce === next.transactionNonce);
  check(run, preparedEntries.length === 1);
  const prepared = preparedEntries[0];
  check(run, isHex64(prepared.transactionFingerprint) && prepared.plan !== null && typeof prepared.plan === 'object' &&
    prepared.references !== null && typeof prepared.references === 'object');
  return { fields, documentBytes, retainedBytes, document, next, actionEntry, prepared };
}

function transactionOf(entry) {
  return { transactionId: entry.transactionId, transactionNonce: entry.transactionNonce,
    transactionFingerprint: entry.transactionFingerprint };
}

function entryFor(run, state, operation, action, substep) {
  const found = state.document.entries.filter((entry) => entry.operation === operation && entry.action === action &&
    entry.substep === substep && entry.transactionId === state.prepared.transactionId &&
    entry.transactionNonce === state.prepared.transactionNonce);
  check(run, found.length === 1 && isHex64(found[0].transactionFingerprint));
  return found[0];
}

function referenceSnapshot(run, state) {
  const snapshot = ownData(ownData(state.document, 'anchor'), 'snapshot');
  const records = ownData(snapshot, 'records');
  const record = ownData(records, 'references');
  const references = ownData(record, 'value');
  check(run, references !== null && typeof references === 'object');
  return references;
}

function applicationBinding(run, slot) {
  const artifacts = ownData(slot, 'artifacts');
  check(run, Array.isArray(artifacts));
  const applications = artifacts.filter((entry) => ownData(entry, 'artifactKind') === 'application');
  check(run, applications.length === 1);
  const binding = applications[0];
  try { validateServiceArtifactBinding(binding, 'linux'); }
  catch { failure(run); }
  check(run, isHex64(ownData(binding, 'bindingFingerprint')));
  return binding;
}

function sourceCandidate(run, candidate, generation) {
  check(run, candidate !== null && typeof candidate === 'object' && !types.isProxy(candidate));
  const manifest = ownData(candidate, 'manifest');
  const inspection = ownData(candidate, 'inspection');
  const archive = ownData(manifest, 'archive');
  const sequence = ownData(manifest, 'releaseSequence');
  const manifestFingerprint = ownData(manifest, 'manifestFingerprint');
  const archiveFingerprint = ownData(archive, 'sha256');
  const treeFingerprint = ownData(inspection, 'treeFingerprint');
  check(run, sequence === (generation === 1 ? 15 : 16) && isHex64(manifestFingerprint) &&
    isHex64(archiveFingerprint) && isHex64(treeFingerprint));
  return { candidate, manifest, manifestFingerprint, archiveFingerprint, treeFingerprint, sequence };
}

function matchBinding(run, source, binding) {
  try { validateServiceArtifactBinding(binding, 'linux'); }
  catch { failure(run); }
  check(run, ownData(binding, 'artifactKind') === 'application' && ownData(binding, 'rootKind') === 'releases' &&
    ownData(binding, 'artifactFingerprint') === source.archiveFingerprint &&
    ownData(binding, 'manifestFingerprint') === source.manifestFingerprint &&
    ownData(binding, 'treeFingerprint') === source.treeFingerprint);
}

function matchPlanCandidate(run, plan, source) {
  const candidate = ownData(plan, 'candidate');
  check(run, ownData(candidate, 'releaseSequence') === source.sequence &&
    ownData(candidate, 'applicationManifestFingerprint') === source.manifestFingerprint &&
    ownData(candidate, 'releaseTreeFingerprint') === source.treeFingerprint);
}

function publicationObserved(run, state) {
  const observed = entryFor(run, state, 'update', 'publish-release', 'observed');
  const binding = observed.evidence;
  try { validateServiceArtifactBinding(binding, 'linux'); }
  catch { failure(run); }
  return { observed, binding };
}

async function pairFor(run, state, operation) {
  const originalSource = sourceCandidate(run, await inspectLinuxSuccessorSource(1), 1);
  const candidateSource = sourceCandidate(run, await inspectLinuxSuccessorSource(2), 2);
  const references = referenceSnapshot(run, state);
  const preparedReferences = state.prepared.references;
  let originalBinding;
  let candidateBinding;
  if (operation === 'update') {
    originalBinding = applicationBinding(run, ownData(references, 'current'));
    ({ binding: candidateBinding } = publicationObserved(run, state));
    check(run, ownData(ownData(preparedReferences, 'current'), 'bindingFingerprint') ===
      ownData(originalBinding, 'bindingFingerprint'));
    matchPlanCandidate(run, state.prepared.plan, candidateSource);
    matchBinding(run, originalSource, originalBinding);
    matchBinding(run, candidateSource, candidateBinding);
  } else {
    // The anchor is the state right after G1, so its current release is the one a
    // rollback returns to. The release it leaves was published by this journal's
    // update, which is another transaction than the prepared one.
    originalBinding = applicationBinding(run, ownData(references, 'current'));
    const published = state.document.entries.filter((entry) => entry.operation === 'update' &&
      entry.action === 'publish-release' && entry.substep === 'observed');
    check(run, published.length === 1);
    candidateBinding = published[0].evidence;
    check(run, ownData(ownData(preparedReferences, 'previous'), 'bindingFingerprint') ===
      ownData(originalBinding, 'bindingFingerprint') &&
      ownData(ownData(preparedReferences, 'current'), 'bindingFingerprint') ===
      ownData(candidateBinding, 'bindingFingerprint'));
    matchPlanCandidate(run, state.prepared.plan, originalSource);
    check(run, ownData(ownData(state.prepared.plan, 'old'), 'applicationManifestFingerprint') ===
      candidateSource.manifestFingerprint);
    matchBinding(run, originalSource, originalBinding);
    matchBinding(run, candidateSource, candidateBinding);
  }
  check(run, ownData(originalBinding, 'bindingFingerprint') !== ownData(candidateBinding, 'bindingFingerprint'));
  return { originalSource, candidateSource, originalBinding, candidateBinding };
}

function receiptBindings(run, state, pair, operation) {
  let reserve;
  let publication;
  if (operation === 'update') {
    reserve = entryFor(run, state, 'update', 'reserve', 'observed');
    publication = entryFor(run, state, 'update', 'publish-release', 'observed');
  } else {
    reserve = state.actionEntry;
    publication = state.actionEntry;
  }
  return {
    transactionId: state.prepared.transactionId,
    transactionNonce: state.prepared.transactionNonce,
    originalBindingFingerprint: ownData(pair.originalBinding, 'bindingFingerprint'),
    preparedFingerprint: state.prepared.transactionFingerprint,
    reserveObservedFingerprint: reserve.transactionFingerprint,
    publicationObservedFingerprint: publication.transactionFingerprint,
    artifactFingerprint: ownData(pair.candidateBinding, 'artifactFingerprint'),
    bindingFingerprint: ownData(pair.candidateBinding, 'bindingFingerprint'),
    manifestFingerprint: ownData(pair.candidateBinding, 'manifestFingerprint'),
    treeFingerprint: ownData(pair.candidateBinding, 'treeFingerprint'),
  };
}

function checkPublicationRevalidation(run, value, state, pair) {
  if (value === null) return;
  const fields = dataFields(value, ['scope', 'transactionId', 'transactionNonce', 'originalBindingFingerprint',
    'candidateBindingFingerprint', 'originalVerified', 'candidateVerified']);
  check(run, fields !== null && fields.scope === 'r1-publications-revalidated' &&
    fields.transactionId === state.prepared.transactionId && fields.transactionNonce === state.prepared.transactionNonce &&
    fields.originalBindingFingerprint === ownData(pair.originalBinding, 'bindingFingerprint') &&
    fields.candidateBindingFingerprint === ownData(pair.candidateBinding, 'bindingFingerprint') &&
    fields.originalVerified === true && fields.candidateVerified === true);
}

function receiptInput(state, pair, bindings) {
  return {
    originalCandidate: pair.originalSource.candidate,
    originalBinding: pair.originalBinding,
    candidate: pair.candidateSource.candidate,
    binding: pair.candidateBinding,
    originalListingFingerprint: null,
    transactionId: state.prepared.transactionId,
    transactionNonce: state.prepared.transactionNonce,
    preparedFingerprint: bindings.preparedFingerprint,
    reserveObservedFingerprint: bindings.reserveObservedFingerprint,
    publicationObservedFingerprint: bindings.publicationObservedFingerprint,
  };
}

async function withLease(run, session, callback) {
  const lease = ownData(session, 'withLease');
  let calls = 0;
  let callbackResult;
  const work = Object.freeze(async function work() {
    calls += 1;
    check(run, calls === 1);
    callbackResult = await callback();
    return callbackResult;
  });
  let returned;
  try { returned = await Reflect.apply(lease, session, [work]); }
  catch (error) {
    if (failures.has(error)) throw error;
    accountThrown(run, error);
    failure(run);
  }
  check(run, calls === 1 && returned === callbackResult);
  return callbackResult;
}

async function issueReceipt(run, session, state, pair, operation) {
  const bindings = receiptBindings(run, state, pair, operation);
  const receipt = await inspectLinuxSuccessorPublicationForSession(session, receiptInput(state, pair, bindings));
  return { receipt, bindings };
}

function reserveEffect(run, session, state) {
  const candidateSource = sourceCandidate(run, state.sourceCandidate, 2);
  matchPlanCandidate(run, state.prepared.plan, candidateSource);
  const candidate = { applicationManifestFingerprint: candidateSource.manifestFingerprint,
    releaseSequence: candidateSource.sequence };
  const result = reserveLinuxSuccessorFloor({ session, transaction: transactionOf(state.prepared), candidate,
    documentBytes: state.documentBytes, retainedBytes: state.retainedBytes });
  const fields = dataFields(result, ['floorFingerprint', 'previousFloorFingerprint', 'revision', 'writes']);
  check(run, fields !== null && isHex64(fields.floorFingerprint) && isHex64(fields.previousFloorFingerprint) &&
    fields.revision === 3 && Number.isSafeInteger(fields.writes) && fields.writes > 0);
  addWrites(run, fields.writes);
  return hash({ previousFloor: fields.previousFloorFingerprint, transaction: state.prepared.transactionFingerprint,
    candidate: state.prepared.plan.candidate.candidateFingerprint, sequence: candidateSource.sequence });
}

async function reserve(run, session, state) {
  state.sourceCandidate = await inspectLinuxSuccessorSource(2);
  return await withLease(run, session, async () => reserveEffect(run, session, state));
}

async function publish(run, session, native, state) {
  const source = await openLinuxSuccessorSource(2);
  let output;
  let failed = false;
  try {
    const candidateSource = sourceCandidate(run, source.candidate, 2);
    matchPlanCandidate(run, state.prepared.plan, candidateSource);
    const references = referenceSnapshot(run, state);
    const originalBinding = applicationBinding(run, ownData(references, 'current'));
    matchBinding(run, sourceCandidate(run, await inspectLinuxSuccessorSource(1), 1), originalBinding);
    check(run, ownData(ownData(state.prepared.references, 'current'), 'bindingFingerprint') ===
      ownData(originalBinding, 'bindingFingerprint'));
    output = await publishLinuxSuccessorRelease({ session, native, source,
      transaction: { serviceKey: state.prepared.serviceKey, transactionNonce: state.prepared.transactionNonce },
      original: { artifactFingerprint: ownData(originalBinding, 'artifactFingerprint'),
        directoryIdentity: ownData(originalBinding, 'directoryIdentity') } });
    const writes = ownData(output, 'writes');
    if (Number.isSafeInteger(writes) && writes >= 0) addWrites(run, writes);
    else { run.ambiguous = true; failure(run); }
  } catch (error) {
    failed = true;
    if (failures.has(error)) {
      run.writes = Math.max(run.writes, error.writes);
      run.ambiguous ||= error.ambiguous;
    } else accountThrown(run, error);
  }
  try {
    const closed = await source.close();
    if (closed !== undefined) { run.ambiguous = true; failed = true; }
  } catch (error) {
    failed = true;
    accountThrown(run, error);
  }
  if (failed) failure(run);
  const fields = dataFields(output, ['binding', 'releaseIdentity', 'entryCount', 'directoryCount', 'byteLength', 'writes']);
  check(run, fields !== null && fields.writes === run.writes && Number.isSafeInteger(fields.entryCount) &&
    fields.entryCount >= 1 && Number.isSafeInteger(fields.directoryCount) && fields.directoryCount >= 1 &&
    Number.isSafeInteger(fields.byteLength) && fields.byteLength >= 0);
  const published = sourceCandidate(run, source.candidate, 2);
  matchBinding(run, published, fields.binding);
  sameBytes(run, fields.releaseIdentity, ownData(fields.binding, 'directoryIdentity'));
  return fields.binding;
}

async function commit(run, session, state) {
  const pair = await pairFor(run, state, 'update');
  checkPublicationRevalidation(run, state.fields.publicationRevalidation, state, pair);
  const commitIntent = entryFor(run, state, 'update', 'commit-floor', 'intent');
  const publication = { bindingFingerprint: ownData(pair.candidateBinding, 'bindingFingerprint'),
    manifestFingerprint: ownData(pair.candidateBinding, 'manifestFingerprint') };
  const result = await withLease(run, session, async () => {
    const { receipt } = await issueReceipt(run, session, state, pair, 'update');
    const committed = commitLinuxSuccessorFloor({ session, transaction: transactionOf(commitIntent), publication, receipt,
      documentBytes: state.documentBytes, retainedBytes: state.retainedBytes });
    const fields = dataFields(committed, ['floorFingerprint', 'revision', 'writes']);
    check(run, fields !== null && isHex64(fields.floorFingerprint) && fields.revision === 4 &&
      Number.isSafeInteger(fields.writes) && fields.writes > 0);
    addWrites(run, fields.writes);
    return fields;
  });
  const reserveObserved = entryFor(run, state, 'update', 'reserve', 'observed');
  return hash({ reservation: reserveObserved.evidence, binding: publication.bindingFingerprint, sequence: 16 });
}

async function verify(run, session, state, operation) {
  const pair = await pairFor(run, state, operation);
  checkPublicationRevalidation(run, state.fields.publicationRevalidation, state, pair);
  await withLease(run, session, async () => {
    const { receipt, bindings } = await issueReceipt(run, session, state, pair, operation);
    check(run, consumeLinuxSuccessorPublicationReceipt(session, receipt, bindings) === true);
  });
  const current = ownData(state.prepared.references, 'current');
  // The journal's candidate is the release this transaction activates.
  const activated = operation === 'rollback' ? pair.originalBinding : pair.candidateBinding;
  const evidence = hash({ current: ownData(current, 'bindingFingerprint'),
    candidate: ownData(activated, 'bindingFingerprint'), transaction: state.prepared.transactionFingerprint });
  return evidence;
}

async function execute(action, operation, session, native, input) {
  const run = { writes: 0, ambiguous: false };
  try {
    const state = prepareContext(run, operation, action, input, session);
    let evidence;
    if (action === 'reserve') evidence = await reserve(run, session, state);
    else if (action === 'publish-release') evidence = await publish(run, session, native, state);
    else if (action === 'commit-floor') evidence = await commit(run, session, state);
    else evidence = await verify(run, session, state, operation);
    return Object.freeze({ evidence, writes: run.writes, ambiguous: false });
  } catch (error) {
    if (failures.has(error)) throw error;
    accountThrown(run, error);
    failure(run);
  }
}

function r1State(run, journal, session, expected) {
  const journalFields = dataFields(journal, ['document', 'retained']);
  check(run, journalFields !== null);
  const documentBytes = copyBytes(run, journalFields.document);
  const retainedBytes = copyBytes(run, journalFields.retained);
  let document;
  let next;
  try {
    document = parse(documentBytes);
    next = nextLinuxSuccessorStep(documentBytes, retainedBytes);
  } catch { failure(run); }
  check(run, Array.isArray(document.entries) && next !== null && next.operation === 'update' &&
    next.action === 'commit-floor' && next.substep === 'intent');
  const prepared = document.entries.filter((entry) => entry.operation === 'update' && entry.action === 'prepared' &&
    entry.substep === 'none' && entry.transactionId === next.transactionId && entry.transactionNonce === next.transactionNonce);
  const reserveObserved = document.entries.filter((entry) => entry.operation === 'update' && entry.action === 'reserve' &&
    entry.substep === 'observed' && entry.transactionId === next.transactionId && entry.transactionNonce === next.transactionNonce);
  const publicationObserved = document.entries.filter((entry) => entry.operation === 'update' &&
    entry.action === 'publish-release' && entry.substep === 'observed' && entry.transactionId === next.transactionId &&
    entry.transactionNonce === next.transactionNonce);
  check(run, prepared.length === 1 && reserveObserved.length === 1 && publicationObserved.length === 1);
  const state = { fields: { publicationRevalidation: null }, documentBytes, retainedBytes, document,
    prepared: prepared[0], actionEntry: next };
  const expectedFields = dataFields(expected, ['transactionId', 'transactionNonce', 'originalBindingFingerprint',
    'candidateBindingFingerprint']);
  check(run, expectedFields !== null && isHex64(expectedFields.originalBindingFingerprint) &&
    isHex64(expectedFields.candidateBindingFingerprint));
  return { state, expected: expectedFields };
}

function create(operation, session, native) {
  const journalOperation = operation === 'recover' ? 'update' : operation;
  validateDependencies(journalOperation, session, native);
  const effects = {};
  for (const action of OPERATIONS[journalOperation]) {
    effects[action] = Object.freeze(async function releaseEffect(input) {
      if (arguments.length !== 1) {
        const run = { writes: 0, ambiguous: false };
        failure(run);
      }
      return execute(action, journalOperation, session, native, input);
    });
  }
  const revalidatePublications = Object.freeze(async function revalidatePublications(input) {
    const run = { writes: 0, ambiguous: false };
    try {
      check(run, journalOperation === 'update' && arguments.length === 1);
      const fields = dataFields(input, ['request', 'authority', 'checkpoint', 'authorization', 'session', 'journal', 'expected'], [], true);
      check(run, fields !== null && sameScopedSession(session, fields.session));
      const { state, expected } = r1State(run, fields.journal, session, fields.expected);
      const pair = await pairFor(run, state, 'update');
      const originalBindingFingerprint = ownData(pair.originalBinding, 'bindingFingerprint');
      const candidateBindingFingerprint = ownData(pair.candidateBinding, 'bindingFingerprint');
      check(run, expected.transactionId === state.prepared.transactionId &&
        expected.transactionNonce === state.prepared.transactionNonce &&
        expected.originalBindingFingerprint === originalBindingFingerprint &&
        expected.candidateBindingFingerprint === candidateBindingFingerprint);
      const bindings = receiptBindings(run, state, pair, 'update');
      await withLease(run, session, async () => {
        const receipt = await inspectLinuxSuccessorPublicationForSession(session, receiptInput(state, pair, bindings));
        check(run, consumeLinuxSuccessorPublicationReceipt(session, receipt, bindings) === true);
      });
      return Object.freeze({ scope: 'r1-publications-revalidated', ...expected,
        originalVerified: true, candidateVerified: true });
    } catch (error) {
      if (failures.has(error)) throw error;
      accountThrown(run, error);
      failure(run);
    }
  });
  return Object.freeze({ effects: Object.freeze(effects), revalidatePublications });
}

export function createLinuxSuccessorReleaseEffects(options) {
  const fields = dataFields(options, ['operation', 'session', 'native']);
  if (fields === null || !['update', 'rollback', 'recover'].includes(fields.operation)) {
    throw new TypeError('invalid Linux successor release effects');
  }
  return create(fields.operation, fields.session, fields.native);
}
