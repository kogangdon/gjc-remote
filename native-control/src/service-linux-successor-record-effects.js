import { createHash } from 'node:crypto';
import { isDeepStrictEqual, types } from 'node:util';
import { canonicalJsonBytes, parseCanonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import {
  validateServiceArtifactBinding,
  validateServiceManifest,
  validateServiceNativeFileFacts,
  validateServiceResourceProof,
  validateServiceStartupProof,
  validateServiceTombstone,
} from '@gjc-remote/shared/service-lifecycle-envelope';
import {
  nextLinuxSuccessorStep,
  projectLinuxSuccessorReferences,
  projectLinuxSuccessorReferencesAfterStep,
} from '../../scripts/linux-successor-journal.mjs';

const LIMITS = Object.freeze({ maxBytes: 16 << 20, maxDepth: 48, maxNodes: 500000 });
const CONTEXT_KEYS = Object.freeze(['request', 'authority', 'session', 'operation', 'step', 'document', 'retained',
  'publicationRevalidation', 'handoverCommit']);
const FACT_KEYS = Object.freeze(['kind', 'device', 'inode', 'size', 'sha256', 'mode', 'owner', 'securitySha256']);
const OPERATION_ACTIONS = Object.freeze({
  update: Object.freeze(['protect-provisional', 'retain-old-resource', 'retain-old-manifest',
    'publish-current-resource', 'publish-current-manifest', 'promote-references']),
  rollback: Object.freeze(['remove-previous-manifest', 'remove-previous-resource', 'retain-old-resource',
    'retain-old-manifest', 'publish-current-resource', 'publish-current-manifest', 'promote-references']),
  uninstall: Object.freeze(['publish-tombstone', 'remove-startup', 'remove-previous-manifest',
    'remove-previous-resource', 'remove-current-manifest', 'remove-current-resource', 'release-references']),
});
const HASH = /^[0-9a-f]{64}$/;
const TYPED_ARRAY = Object.getPrototypeOf(Uint8Array.prototype);
const BUFFER_OF = Object.getOwnPropertyDescriptor(TYPED_ARRAY, 'buffer').get;
const BYTE_LENGTH_OF = Object.getOwnPropertyDescriptor(TYPED_ARRAY, 'byteLength').get;
const failures = new WeakSet();

function plain(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) && !types.isProxy(value) &&
    Object.getPrototypeOf(value) === Object.prototype;
}

function dataFields(value, keys, frozen = false) {
  if (!plain(value) || (frozen && !Object.isFrozen(value))) return null;
  const own = Reflect.ownKeys(value);
  if (own.length !== keys.length || own.some((key) => typeof key !== 'string' || !keys.includes(key))) return null;
  const result = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) return null;
    result[key] = descriptor.value;
  }
  return result;
}

function jsonValue(value, seen = new WeakSet()) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return true;
  if (typeof value === 'number') return Number.isFinite(value);
  if (typeof value !== 'object' || types.isProxy(value) || seen.has(value)) return false;
  seen.add(value);
  let valid = true;
  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype) valid = false;
    else {
      const keys = Reflect.ownKeys(value);
      if (keys.length !== value.length + 1 || !keys.includes('length')) valid = false;
      for (let index = 0; valid && index < value.length; index += 1) {
        const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
        if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value') || !jsonValue(descriptor.value, seen)) valid = false;
      }
    }
  } else if (Object.getPrototypeOf(value) !== Object.prototype) valid = false;
  else {
    for (const key of Reflect.ownKeys(value)) {
      if (typeof key !== 'string') { valid = false; break; }
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value') || !jsonValue(descriptor.value, seen)) {
        valid = false;
        break;
      }
    }
  }
  seen.delete(value);
  return valid;
}

function ownData(value, key) {
  if (value === null || (typeof value !== 'object' && typeof value !== 'function') || types.isProxy(value)) return undefined;
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  return descriptor !== undefined && Object.hasOwn(descriptor, 'value') ? descriptor.value : undefined;
}

function failure(run) {
  const error = new Error('Linux successor CONTROL record effect refused');
  error.code = 'SERVICE_LINUX_SUCCESSOR_RECORD_EFFECT_REFUSED';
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
  if (ambiguous || writes > 0) run.ambiguous = true;
}

function invoke(run, session, method, args) {
  let result;
  try {
    result = Reflect.apply(method, session, args);
  } catch (error) {
    accountThrown(run, error);
    failure(run);
  }
  return result;
}

function writeFields(run, result, keys) {
  const fields = dataFields(result, keys);
  const writes = ownData(result, 'writes');
  if (!Number.isSafeInteger(writes) || writes < 0) {
    run.ambiguous = true;
    failure(run);
  }
  addWrites(run, writes);
  check(run, writes > 0 && fields !== null);
  return fields;
}

function copyBytes(run, value) {
  check(run, !types.isProxy(value) && Buffer.isBuffer(value) && !types.isSharedArrayBuffer(BUFFER_OF.call(value)));
  const length = BYTE_LENGTH_OF.call(value);
  check(run, length > 0 && length <= LIMITS.maxBytes);
  const copy = Buffer.alloc(length);
  copy.set(value);
  return copy;
}

function encode(value) {
  return canonicalJsonBytes(value, LIMITS);
}

function parse(bytes) {
  return parseCanonicalJsonBytes(bytes, LIMITS);
}

function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function checkedFacts(run, value, bytes) {
  const facts = dataFields(value, FACT_KEYS);
  check(run, facts !== null);
  validateServiceNativeFileFacts(facts, 'linux');
  check(run, facts.size === bytes.length && facts.sha256 === sha256(bytes));
  return parse(encode(facts));
}

function recordRead(run, session, name, validator = null) {
  const raw = invoke(run, session, session.readRecord, [name]);
  const absent = dataFields(raw, ['present']);
  if (absent !== null && absent.present === false) return null;
  const fields = dataFields(raw, ['present', 'bytes', 'facts']);
  check(run, fields !== null && fields.present === true);
  const bytes = copyBytes(run, fields.bytes);
  const facts = checkedFacts(run, fields.facts, bytes);
  const value = parse(bytes);
  check(run, encode(value).equals(bytes));
  if (validator !== null) validator(value);
  return { bytes, facts, value };
}

function verifyReadback(run, session, name, bytes, facts) {
  const reread = recordRead(run, session, name);
  check(run, reread !== null && reread.bytes.equals(bytes) && isDeepStrictEqual(reread.facts, facts));
}

function publish(run, session, name, bytes, expected) {
  const raw = invoke(run, session, session.publishRecord, [name, bytes, expected]);
  const fields = writeFields(run, raw, ['facts', 'writes']);
  const facts = checkedFacts(run, fields.facts, bytes);
  verifyReadback(run, session, name, bytes, facts);
  return facts;
}

function remove(run, session, name, expected) {
  const raw = invoke(run, session, session.removeRecord, [name, expected]);
  const fields = writeFields(run, raw, ['removed', 'writes']);
  check(run, fields.removed === true);
  check(run, recordRead(run, session, name) === null);
}

function requiredRecord(run, session, name, validator = null) {
  const record = recordRead(run, session, name, validator);
  check(run, record !== null);
  return record;
}

function readReferenceRecord(run, session, expectedBytes) {
  const record = requiredRecord(run, session, 'references');
  check(run, record.bytes.equals(expectedBytes));
  check(run, record.value !== null && record.value.kind === 'service-reference-record' &&
    Array.isArray(record.value.current?.artifacts ?? []) && Array.isArray(record.value.previous?.artifacts ?? []) &&
    Array.isArray(record.value.provisional?.artifacts ?? []));
  return record;
}

function applicationArtifact(run, slot) {
  check(run, slot !== null && typeof slot === 'object' && Array.isArray(slot.artifacts));
  const applications = slot.artifacts.filter((artifact) => artifact?.artifactKind === 'application');
  check(run, applications.length === 1);
  const application = applications[0];
  validateServiceArtifactBinding(application, 'linux');
  check(run, HASH.test(application.bindingFingerprint));
  return application;
}

function assertPair(run, session, references, slotName, manifestName, resourceName) {
  const slot = references[slotName];
  check(run, slot !== null && typeof slot === 'object');
  const application = applicationArtifact(run, slot);
  const manifest = requiredRecord(run, session, manifestName, validateServiceManifest);
  const resource = requiredRecord(run, session, resourceName, validateServiceResourceProof);
  check(run, manifest.value.serviceKey === references.serviceKey && resource.value.serviceKey === references.serviceKey &&
    manifest.value.component === 'daemon' && resource.value.component === 'daemon' &&
    manifest.value.platform === 'linux' && resource.value.platform === 'linux' &&
    manifest.value.architecture === 'x64' && resource.value.architecture === 'x64' &&
    manifest.value.serviceGeneration === slot.serviceGeneration && resource.value.serviceGeneration === slot.serviceGeneration &&
    resource.value.transactionId === slot.transactionId && resource.value.transactionNonce === slot.transactionNonce &&
    application.manifestFingerprint === manifest.value.applicationManifestFingerprint &&
    resource.value.applicationManifestFingerprint === manifest.value.applicationManifestFingerprint &&
    manifest.value.resourceProof === resource.value.resourceProof);
  return { manifest, resource };
}

function transactionPlan(run, documentBytes, step) {
  const document = parse(documentBytes);
  check(run, Array.isArray(document.entries));
  const prepared = document.entries.filter((entry) => entry.action === 'prepared' &&
    entry.operation === step.operation && entry.serviceGeneration === step.serviceGeneration &&
    entry.transactionId === step.transactionId && entry.transactionNonce === step.transactionNonce);
  check(run, prepared.length === 1 && prepared[0].plan !== null && typeof prepared[0].plan === 'object');
  return prepared[0].plan;
}

function prepareContext(run, operation, session, input) {
  const fields = dataFields(input, CONTEXT_KEYS, true);
  check(run, fields !== null && fields.operation === operation && plain(fields.session) && Object.isFrozen(fields.session) &&
    ownData(fields.session, 'readRecord') === session.readRecord &&
    ownData(fields.session, 'publishRecord') === session.publishRecord &&
    ownData(fields.session, 'removeRecord') === session.removeRecord && ownData(fields.session, 'readJournal') === undefined &&
    ownData(fields.session, 'appendEntry') === undefined && ownData(fields.session, 'close') === undefined);
  const submittedStep = dataFields(fields.step, ['operation', 'serviceGeneration', 'transactionId', 'transactionNonce',
    'ordinal', 'action', 'substep', 'expected'], true);
  check(run, submittedStep !== null && jsonValue(submittedStep));
  const document = copyBytes(run, fields.document);
  const retained = copyBytes(run, fields.retained);
  const next = nextLinuxSuccessorStep(document, retained);
  check(run, next !== null && next.operation === operation && next.action === submittedStep.action &&
    next.substep === 'observed' && encode(next).equals(encode(submittedStep)) && next.expected !== null);
  return { fields, document, retained, step: next, plan: transactionPlan(run, document, next) };
}

function referenceBefore(run, session, document, retained) {
  const bytes = projectLinuxSuccessorReferences(document, retained);
  return { bytes, record: readReferenceRecord(run, session, bytes) };
}

function referencesAfter(run, session, context, before) {
  const bytes = projectLinuxSuccessorReferencesAfterStep(context.document, context.retained);
  const value = parse(bytes);
  const evidence = context.step.expected;
  if (context.step.action === 'protect-provisional') {
    check(run, value.provisional !== null && applicationArtifact(run, value.provisional).bindingFingerprint === evidence &&
      value.current !== null && encode(value.previous).equals(encode(before.record.value.previous)));
  } else if (context.step.action === 'promote-references') {
    check(run, value.current !== null && value.previous !== null && value.provisional === null);
  } else {
    check(run, value.current === null && value.previous === null &&
      encode(value.provisional).equals(encode(before.record.value.provisional)));
  }
  return { bytes, value };
}

function publishReferences(run, session, before, after) {
  publish(run, session, 'references', after.bytes, { bytes: before.record.bytes, facts: before.record.facts });
}

function oldProofs(run, plan) {
  check(run, plan.old !== null && typeof plan.old === 'object' && HASH.test(plan.old.manifestFingerprint ?? '') &&
    HASH.test(plan.old.resourceProof ?? ''));
  return plan.old;
}

function perform(action, run, operation, session, input) {
  const context = prepareContext(run, operation, session, input);
  const { step, document, retained, plan } = context;
  const expected = step.expected;
  const old = oldProofs(run, plan);
  const before = referenceBefore(run, session, document, retained);
  const refs = before.record.value;

  switch (action) {
    case 'protect-provisional': {
      const current = assertPair(run, session, refs, 'current', 'manifest:current', 'resource:current');
      check(run, current.manifest.value.manifestFingerprint === old.manifestFingerprint &&
        current.resource.value.resourceProof === old.resourceProof);
      const after = referencesAfter(run, session, context, before);
      publishReferences(run, session, before, after);
      return expected;
    }
    case 'promote-references': {
      const after = referencesAfter(run, session, context, before);
      assertPair(run, session, after.value, 'current', 'manifest:current', 'resource:current');
      assertPair(run, session, after.value, 'previous', 'manifest:previous', 'resource:previous');
      publishReferences(run, session, before, after);
      return expected;
    }
    case 'retain-old-resource': {
      const current = assertPair(run, session, refs, 'current', 'manifest:current', 'resource:current');
      check(run, current.manifest.value.manifestFingerprint === old.manifestFingerprint &&
        current.resource.value.resourceProof === expected && expected === old.resourceProof &&
        recordRead(run, session, 'resource:previous') === null && recordRead(run, session, 'manifest:previous') === null);
      publish(run, session, 'resource:previous', current.resource.bytes, null);
      return expected;
    }
    case 'retain-old-manifest': {
      const current = assertPair(run, session, refs, 'current', 'manifest:current', 'resource:current');
      const retainedResource = requiredRecord(run, session, 'resource:previous', validateServiceResourceProof);
      check(run, current.manifest.value.manifestFingerprint === expected && expected === old.manifestFingerprint &&
        current.resource.value.resourceProof === old.resourceProof && retainedResource.value.resourceProof === old.resourceProof &&
        recordRead(run, session, 'manifest:previous') === null);
      publish(run, session, 'manifest:previous', current.manifest.bytes, null);
      return expected;
    }
    case 'publish-current-resource': {
      const current = assertPair(run, session, refs, 'current', 'manifest:current', 'resource:current');
      validateServiceResourceProof(expected);
      check(run, current.manifest.value.manifestFingerprint === old.manifestFingerprint &&
        current.resource.value.resourceProof === old.resourceProof && expected.resourceProof === plan.final.resourceProof &&
        expected.serviceGeneration === plan.final.serviceGeneration &&
        expected.applicationManifestFingerprint === plan.final.applicationManifestFingerprint);
      publish(run, session, 'resource:current', encode(expected),
        { bytes: current.resource.bytes, facts: current.resource.facts });
      return expected;
    }
    case 'publish-current-manifest': {
      const currentManifest = requiredRecord(run, session, 'manifest:current', validateServiceManifest);
      const currentResource = requiredRecord(run, session, 'resource:current', validateServiceResourceProof);
      validateServiceManifest(expected);
      check(run, currentManifest.value.manifestFingerprint === old.manifestFingerprint &&
        currentResource.value.resourceProof === plan.final.resourceProof &&
        expected.manifestFingerprint === plan.final.manifestFingerprint &&
        expected.resourceProof === currentResource.value.resourceProof &&
        expected.serviceGeneration === plan.final.serviceGeneration &&
        expected.applicationManifestFingerprint === plan.final.applicationManifestFingerprint);
      publish(run, session, 'manifest:current', encode(expected),
        { bytes: currentManifest.bytes, facts: currentManifest.facts });
      return expected;
    }
    case 'remove-previous-manifest': {
      const previous = requiredRecord(run, session, 'manifest:previous', validateServiceManifest);
      const priorResource = requiredRecord(run, session, 'resource:previous', validateServiceResourceProof);
      check(run, previous.value.manifestFingerprint === expected && priorResource.value.resourceProof ===
        previous.value.resourceProof);
      assertPair(run, session, refs, 'previous', 'manifest:previous', 'resource:previous');
      remove(run, session, 'manifest:previous', { bytes: previous.bytes, facts: previous.facts });
      return expected;
    }
    case 'remove-previous-resource': {
      const previous = requiredRecord(run, session, 'resource:previous', validateServiceResourceProof);
      check(run, previous.value.resourceProof === expected && recordRead(run, session, 'manifest:previous') === null);
      remove(run, session, 'resource:previous', { bytes: previous.bytes, facts: previous.facts });
      return expected;
    }
    case 'publish-tombstone': {
      validateServiceTombstone(expected);
      const current = assertPair(run, session, refs, 'current', 'manifest:current', 'resource:current');
      check(run, current.manifest.value.manifestFingerprint === old.manifestFingerprint &&
        current.resource.value.resourceProof === old.resourceProof && recordRead(run, session, 'tombstone') === null);
      publish(run, session, 'tombstone', encode(expected), null);
      return expected;
    }
    case 'remove-startup': {
      const startup = requiredRecord(run, session, 'startup', validateServiceStartupProof);
      check(run, startup.value.startupProof === expected);
      remove(run, session, 'startup', { bytes: startup.bytes, facts: startup.facts });
      return expected;
    }
    case 'remove-current-manifest': {
      const manifest = requiredRecord(run, session, 'manifest:current', validateServiceManifest);
      const resource = requiredRecord(run, session, 'resource:current', validateServiceResourceProof);
      check(run, manifest.value.manifestFingerprint === expected && expected === old.manifestFingerprint &&
        resource.value.resourceProof === old.resourceProof && manifest.value.resourceProof === resource.value.resourceProof);
      assertPair(run, session, refs, 'current', 'manifest:current', 'resource:current');
      remove(run, session, 'manifest:current', { bytes: manifest.bytes, facts: manifest.facts });
      return expected;
    }
    case 'remove-current-resource': {
      const resource = requiredRecord(run, session, 'resource:current', validateServiceResourceProof);
      check(run, resource.value.resourceProof === expected && expected === old.resourceProof &&
        recordRead(run, session, 'manifest:current') === null);
      remove(run, session, 'resource:current', { bytes: resource.bytes, facts: resource.facts });
      return expected;
    }
    case 'release-references': {
      check(run, HASH.test(expected ?? ''));
      const tombstone = requiredRecord(run, session, 'tombstone', validateServiceTombstone);
      check(run, tombstone.value.tombstoneFingerprint === expected);
      const after = referencesAfter(run, session, context, before);
      publishReferences(run, session, before, after);
      return expected;
    }
    default:
      failure(run);
  }
}

function create(operation, session) {
  const journalOperation = operation === 'recover' ? 'update' : operation;
  if (typeof journalOperation !== 'string' || !Object.hasOwn(OPERATION_ACTIONS, journalOperation) ||
      session === null || typeof session !== 'object' ||
      types.isProxy(session) || !Object.isFrozen(session) ||
      ['readRecord', 'publishRecord', 'removeRecord'].some((name) => {
        const descriptor = Object.getOwnPropertyDescriptor(session, name);
        return descriptor === undefined || !Object.hasOwn(descriptor, 'value') || typeof descriptor.value !== 'function' ||
          types.isProxy(descriptor.value) || types.isGeneratorFunction(descriptor.value);
      })) throw new TypeError('invalid Linux successor record effects');

  const effects = {};
  for (const action of OPERATION_ACTIONS[journalOperation]) {
    effects[action] = Object.freeze((input) => {
      const run = { writes: 0, ambiguous: false };
      try {
        const evidence = perform(action, run, journalOperation, session, input);
        return Object.freeze({ evidence, writes: run.writes, ambiguous: false });
      } catch (error) {
        if (failures.has(error)) throw error;
        failure(run);
      }
    });
  }
  return Object.freeze(effects);
}

/**
 * Replace the CONTROL startup record with the proof that `observe-startup`
 * returned, before its journal entry is appended. A later uninstall removes
 * exactly the proof its journal names, so the record must follow every trial.
 */
export function publishLinuxSuccessorStartup(session, proof) {
  const run = { writes: 0, ambiguous: false };
  try {
    validateServiceStartupProof(proof);
    const previous = requiredRecord(run, session, 'startup', validateServiceStartupProof);
    check(run, proof.serviceKey === previous.value.serviceKey &&
      proof.serviceGeneration === previous.value.serviceGeneration + 1);
    publish(run, session, 'startup', encode(proof), { bytes: previous.bytes, facts: previous.facts });
    return run.writes;
  } catch (error) {
    if (failures.has(error)) throw error;
    failure(run);
  }
}

/**
 * Bind the CONTROL record mutations for one journal operation to its active
 * session. Recovery that resumes an update uses the `update` operation scope.
 * The host's handover receipt is accepted as context but is not used as record
 * evidence or authorization by these effects.
 */
export function createLinuxSuccessorRecordEffects(input) {
  const fields = dataFields(input, ['operation', 'session']);
  if (fields === null) throw new TypeError('invalid Linux successor record effects');
  return create(fields.operation, fields.session);
}
