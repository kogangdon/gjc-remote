// Private journal controller for the Linux successor profile. The host owns
// journal ordering and replay; the staged management copy supplies the locked
// session, physical fence, delegation, and every operation-specific effect.
import { types } from 'node:util';
import { canonicalJsonBytes, canonicalJsonHash, parseCanonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import {
  appendLinuxSuccessorEntry,
  headLinuxSuccessorEntry,
  nextLinuxSuccessorStep,
  planLinuxSuccessorTransaction,
  inspectLinuxSuccessorJournal,
} from '../../scripts/linux-successor-journal.mjs';
import { linuxSuccessorEvidenceDigest } from '../../scripts/linux-successor-evidence.mjs';
import { inspectLinuxSuccessorHandoverBoundary } from './service-linux-successor-handover.js';
import { inspectLinuxSuccessorRecoveryBoundary } from './service-linux-successor-recovery.js';

const LIMITS = { maxBytes: 16 << 20, maxDepth: 48, maxNodes: 500000 };
const HASH = /^[0-9a-f]{64}$/;
const OPERATIONS = Object.freeze(['update', 'rollback', 'uninstall', 'recover']);
const COMMON = Object.freeze(['unlink-enable', 'suppress-old', 'reload-old', 'stop-old', 'prove-quiescence']);
const UPDATE = Object.freeze(['reserve', 'publish-release', 'commit-floor', 'verify-publications', 'protect-provisional',
  ...COMMON, 'publish-trial', 'reload-trial', 'start-trial', 'observe-startup', 'arm-restart', 'reload-restart',
  'enable', 'reload-enabled', 'retain-old-resource', 'retain-old-manifest', 'publish-current-resource',
  'publish-current-manifest', 'promote-references']);
const ROLLBACK = Object.freeze(['verify-publications', ...COMMON, 'publish-trial', 'reload-trial', 'start-trial',
  'observe-startup', 'arm-restart', 'reload-restart', 'enable', 'reload-enabled', 'remove-previous-manifest',
  'remove-previous-resource', 'retain-old-resource', 'retain-old-manifest', 'publish-current-resource',
  'publish-current-manifest', 'promote-references']);
const UNINSTALL = Object.freeze([...COMMON, 'publish-tombstone', 'remove-dropin', 'remove-directory', 'reload-removed',
  'verify-instance-absent', 'remove-startup', 'remove-previous-manifest', 'remove-previous-resource',
  'remove-current-manifest', 'remove-current-resource', 'release-references']);
export const LINUX_SUCCESSOR_OPERATION_ACTIONS = Object.freeze({
  update: UPDATE,
  rollback: ROLLBACK,
  uninstall: UNINSTALL,
  recover: UPDATE,
});
const NORMAL_KEYS = Object.freeze(['operation', 'withSession', 'readJournalState', 'fence', 'delegation', 'preparePlan', 'effects']);
const UPDATE_KEYS = Object.freeze([...NORMAL_KEYS, 'checkpoint']);
const RECOVERY_KEYS = Object.freeze(['operation', 'withSession', 'readJournalState', 'fence', 'effects', 'recovery']);
const RECOVERY_DEPENDENCY_KEYS = Object.freeze([
  'readBoundary', 'readHandoverBoundary', 'authenticateDelegation', 'commitHandover', 'revalidatePublications',
]);
const HANDOVER_STABLE_KEYS = Object.freeze(['scope', 'point', 'writes', 'checkpointHeadFingerprint',
  'checkpointFenceHeadSha256', 'observerStop', 'stopExpectedAtNs', 'stopCommitment', 'socket', 'predecessor',
  'retirementEventSeqnum', 'retirementFenceSha256', 'bootId', 'sampler']);
const TYPED_ARRAY = Object.getPrototypeOf(Uint8Array.prototype);
const BUFFER_OF = Object.getOwnPropertyDescriptor(TYPED_ARRAY, 'buffer').get;
const BYTE_LENGTH_OF = Object.getOwnPropertyDescriptor(TYPED_ARRAY, 'byteLength').get;

function plain(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) && !types.isProxy(value) &&
    Object.getPrototypeOf(value) === Object.prototype;
}

function dataFields(value, keys, frozen = false) {
  if (!plain(value) || (frozen && !Object.isFrozen(value))) return null;
  const own = Reflect.ownKeys(value);
  if (own.length !== keys.length) return null;
  const result = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) return null;
    result[key] = descriptor.value;
  }
  return result;
}

function frozenFunction(value) {
  return typeof value === 'function' && !types.isProxy(value) && !types.isGeneratorFunction(value) &&
    Object.isFrozen(value);
}

function copyBytes(value) {
  if (types.isProxy(value) || !Buffer.isBuffer(value) || types.isSharedArrayBuffer(BUFFER_OF.call(value))) return null;
  const length = BYTE_LENGTH_OF.call(value);
  if (length === 0 || length > LIMITS.maxBytes) return null;
  const bytes = Buffer.alloc(length);
  bytes.set(value);
  return bytes;
}

function cloneJson(value) {
  return parseCanonicalJsonBytes(canonicalJsonBytes(value, LIMITS), LIMITS);
}

function freezeTree(value, seen = new WeakSet()) {
  if (value === null || typeof value !== 'object' || seen.has(value)) return value;
  if (types.isProxy(value)) throw new TypeError('invalid Linux successor host evidence');
  seen.add(value);
  for (const key of Reflect.ownKeys(value)) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value')) throw new TypeError('invalid Linux successor host evidence');
    freezeTree(descriptor.value, seen);
  }
  return Object.freeze(value);
}

function failure(code = 'SERVICE_PENDING', writes = 0, ambiguous = true) {
  const error = new Error('Linux successor execution refused');
  error.code = code;
  error.writes = Number.isSafeInteger(writes) && writes >= 0 ? writes : 0;
  error.ambiguous = ambiguous === true;
  return error;
}

function reportedWrites(value) {
  if (value === null || typeof value !== 'object' || types.isProxy(value)) return 0;
  const direct = Object.getOwnPropertyDescriptor(value, 'writes')?.value;
  if (Number.isSafeInteger(direct) && direct >= 0) return direct;
  const nested = Object.getOwnPropertyDescriptor(value, 'result')?.value;
  if (nested === null || typeof nested !== 'object' || types.isProxy(nested)) return 0;
  const resultWrites = Object.getOwnPropertyDescriptor(nested, 'writes')?.value;
  return Number.isSafeInteger(resultWrites) && resultWrites >= 0 ? resultWrites : 0;
}

function addWrites(current, added) {
  const total = current + added;
  if (!Number.isSafeInteger(current) || current < 0 || !Number.isSafeInteger(added) || added < 0 || !Number.isSafeInteger(total)) {
    throw failure('SERVICE_PENDING', Number.isSafeInteger(current) && current >= 0 ? current : 0, true);
  }
  return total;
}

function safeFailure(error, writes) {
  if (error !== null && typeof error === 'object' && !types.isProxy(error)) {
    const code = Object.getOwnPropertyDescriptor(error, 'code')?.value;
    const reportedWrites = Object.getOwnPropertyDescriptor(error, 'writes')?.value;
    const ambiguous = Object.getOwnPropertyDescriptor(error, 'ambiguous')?.value;
    if (typeof code === 'string' && /^SERVICE_[A-Z0-9_]+$/.test(code) &&
        Number.isSafeInteger(reportedWrites) && reportedWrites >= 0 && typeof ambiguous === 'boolean') {
      return failure(code, Math.max(writes, reportedWrites), ambiguous);
    }
  }
  return failure('SERVICE_PENDING', writes, true);
}

// A failed step or journal append counts only its own writes. Use this once,
// where it is caught: `safeFailure` keeps an accumulated count, it adds nothing.
function stepFailure(error, writesBefore) {
  const { code, writes, ambiguous } = safeFailure(error, 0);
  return failure(code, addWrites(writesBefore, writes), ambiguous);
}

function requireJournalState(value) {
  const fields = dataFields(value, ['document', 'retained']);
  const document = fields === null ? null : copyBytes(fields.document);
  const retained = fields === null ? null : copyBytes(fields.retained);
  if (document === null || retained === null) throw failure();
  parseCanonicalJsonBytes(document, LIMITS);
  parseCanonicalJsonBytes(retained, LIMITS);
  inspectLinuxSuccessorJournal(document, retained);
  return { document, retained };
}

function controlMatches(control, documentBytes) {
  const fields = dataFields(control, ['head', 'entries', 'pending']);
  if (fields === null || fields.pending !== null || !Array.isArray(fields.entries) || types.isProxy(fields.entries)) return false;
  const document = parseCanonicalJsonBytes(documentBytes, LIMITS);
  const prefix = document.anchor?.snapshot?.journalEntries;
  if (!Array.isArray(prefix) || !Array.isArray(document.entries) ||
      fields.entries.length !== prefix.length + document.entries.length) return false;
  const expected = [...prefix.map((row) => row.value), ...document.entries];
  for (let index = 0; index < expected.length; index += 1) {
    const entry = dataFields(fields.entries[index], ['sequence', 'bytes', 'facts']);
    const bytes = entry === null ? null : copyBytes(entry.bytes);
    if (entry === null || entry.sequence !== index + 1 || bytes === null ||
        !bytes.equals(canonicalJsonBytes(expected[index], LIMITS))) return false;
  }
  const head = dataFields(fields.head, ['bytes', 'facts']);
  const headBytes = head === null ? null : copyBytes(head.bytes);
  return headBytes !== null && headBytes.equals(canonicalJsonBytes(document.head, LIMITS));
}

function assertControl(session, documentBytes) {
  if (!session || typeof session.readJournal !== 'function' || typeof session.appendEntry !== 'function' ||
      !controlMatches(session.readJournal(), documentBytes)) throw failure();
}

function scopedSession(session) {
  const result = {};
  for (const key of Reflect.ownKeys(session)) {
    if (key === 'readJournal' || key === 'appendEntry' || key === 'close') continue;
    const descriptor = Object.getOwnPropertyDescriptor(session, key);
    if (!descriptor) throw failure();
    Object.defineProperty(result, key, descriptor);
  }
  return Object.freeze(result);
}

function pendingRetention(retainedBytes, pendingFingerprint) {
  const retained = parseCanonicalJsonBytes(retainedBytes, LIMITS);
  return canonicalJsonBytes({ ...retained, pendingFingerprint }, LIMITS);
}

function publishedRetention(retainedBytes, head) {
  const retained = parseCanonicalJsonBytes(retainedBytes, LIMITS);
  return canonicalJsonBytes({ ...retained, headFingerprint: head.headFingerprint, pendingFingerprint: null }, LIMITS);
}

function publishedDocument(pendingDocumentBytes, headBytes) {
  const pending = parseCanonicalJsonBytes(pendingDocumentBytes, LIMITS);
  const head = parseCanonicalJsonBytes(headBytes, LIMITS);
  return canonicalJsonBytes({ anchor: pending.anchor, entries: pending.entries, head }, LIMITS);
}

function nextGeneration(documentBytes) {
  const document = parseCanonicalJsonBytes(documentBytes, LIMITS);
  const tail = document.entries.at(-1) ?? document.anchor.snapshot.journalEntries.at(-1)?.value;
  if (!tail || !Number.isSafeInteger(tail.serviceGeneration) || tail.serviceGeneration < 1) throw failure();
  const generation = tail.serviceGeneration + 1;
  if (!Number.isSafeInteger(generation)) throw failure();
  return generation;
}

function checkpointMatches(left, right) {
  return left.scope === right.scope && left.point === right.point && left.headFingerprint === right.headFingerprint &&
    canonicalJsonHash(left.next, LIMITS) === canonicalJsonHash(right.next, LIMITS);
}

function r1PublicationExpectation(documentBytes) {
  const document = parseCanonicalJsonBytes(documentBytes, LIMITS);
  const prepared = document.entries.find((entry) => entry.operation === 'update' && entry.action === 'prepared');
  const reserve = document.entries.find((entry) => entry.operation === 'update' && entry.action === 'reserve' &&
    entry.substep === 'observed');
  const publication = document.entries.find((entry) => entry.operation === 'update' && entry.action === 'publish-release' &&
    entry.substep === 'observed');
  const candidate = publication?.evidence;
  const originalBindingFingerprint = prepared?.references?.current?.bindingFingerprint;
  if (!prepared || !reserve || !publication || typeof prepared.transactionId !== 'string' ||
      typeof prepared.transactionNonce !== 'string' || !HASH.test(originalBindingFingerprint ?? '') ||
      !candidate || !HASH.test(candidate.bindingFingerprint ?? '')) throw failure('SERVICE_PENDING', 0, false);
  return Object.freeze({ transactionId: prepared.transactionId, transactionNonce: prepared.transactionNonce,
    originalBindingFingerprint, candidateBindingFingerprint: candidate.bindingFingerprint });
}

function sameHandoverRetirement(previous, current) {
  const keys = [...HANDOVER_STABLE_KEYS, 'headSha256', 'casHeadSha256'];
  const before = dataFields(previous, keys, true);
  const after = dataFields(current, keys, true);
  if (before === null || after === null || previous.headSha256 !== previous.casHeadSha256 ||
      current.headSha256 !== current.casHeadSha256 || !HASH.test(previous.casHeadSha256 ?? '') ||
      !HASH.test(current.casHeadSha256 ?? '')) return false;
  // Only the chain tail may advance while the controller takes its locks.
  return HANDOVER_STABLE_KEYS.every(key => canonicalJsonHash(before[key], LIMITS) === canonicalJsonHash(after[key], LIMITS));
}

function observerChainExtends(input, previous) {
  const fields = dataFields(input, ['fixedPrefix', 'growingEvidence', 'observerStop', 'expectedRetirementFenceSha256']);
  if (fields?.expectedRetirementFenceSha256 !== previous.retirementFenceSha256) return false;
  const growing = fields === null ? null : dataFields(fields.growingEvidence,
    ['records', 'headSha256', 'journal', 'recoveryDelegationSha256']);
  if (growing === null || !Array.isArray(growing.records) || types.isProxy(growing.records) ||
      growing.recoveryDelegationSha256 !== null) return false;
  try {
    return growing.records.some((record) => linuxSuccessorEvidenceDigest(record) === previous.casHeadSha256);
  } catch {
    return false;
  }
}

function invoke(fn, receiver, ...args) {
  return Reflect.apply(fn, receiver, args);
}

function createHost(input) {
  if (!plain(input) || !OPERATIONS.includes(input.operation)) throw new TypeError('invalid Linux successor host operation');
  const operation = input.operation;
  const keys = operation === 'recover' ? RECOVERY_KEYS : operation === 'update' ? UPDATE_KEYS : NORMAL_KEYS;
  const config = dataFields(input, keys);
  if (config === null || config.operation !== operation || !frozenFunction(config.withSession) ||
      !frozenFunction(config.readJournalState) || !frozenFunction(config.fence)) {
    throw new TypeError('invalid Linux successor host dependencies');
  }

  const requiredActions = [...new Set(LINUX_SUCCESSOR_OPERATION_ACTIONS[operation])];
  const effects = dataFields(config.effects, requiredActions, true);
  if (effects === null || requiredActions.some((action) => !frozenFunction(effects[action]))) {
    throw new TypeError('Linux successor host requires every operation-scoped effect');
  }

  const recovery = operation === 'recover' ? dataFields(config.recovery, RECOVERY_DEPENDENCY_KEYS, true) : null;
  if (operation === 'recover' && (recovery === null || RECOVERY_DEPENDENCY_KEYS.some((key) => !frozenFunction(recovery[key])))) {
    throw new TypeError('Linux successor recovery dependencies are incomplete');
  }
  if (operation !== 'recover' && (!frozenFunction(config.delegation) || !frozenFunction(config.preparePlan))) {
    throw new TypeError('Linux successor operation requires a delegation and plan provider');
  }
  if (operation === 'update' && !frozenFunction(config.checkpoint)) {
    throw new TypeError('Linux successor update requires a checkpoint provider');
  }

  async function withSession(context, callback) {
    let count = 0;
    let callbackResult;
    const run = async (session) => {
      count += 1;
      if (count !== 1 || session === null || typeof session !== 'object' || types.isProxy(session)) throw failure();
      callbackResult = await callback(session);
      return callbackResult;
    };
    Object.freeze(run);
    const returned = await invoke(config.withSession, config, context, run);
    if (count !== 1 || returned !== callbackResult) throw failure('SERVICE_PENDING', reportedWrites(callbackResult), true);
    return callbackResult;
  }

  async function readState(request, authority, session) {
    const state = await invoke(config.readJournalState, config, Object.freeze({
      request, authority, session: scopedSession(session),
    }));
    const copied = requireJournalState(state);
    assertControl(session, copied.document);
    return copied;
  }

  async function fenceFor({ request, authority, session, operation: journalOperation, step, evidence,
    document, retained, publicationRevalidation = null, handoverCommit = null }) {
    const result = await invoke(config.fence, config, Object.freeze({
      request, authority, session: scopedSession(session), operation: journalOperation, step: freezeTree(cloneJson(step)),
      evidence: evidence === undefined ? null : freezeTree(cloneJson(evidence)),
      document: Buffer.from(document), retained: Buffer.from(retained), publicationRevalidation, handoverCommit,
    }));
    if (typeof result !== 'string' || !HASH.test(result)) throw failure();
    return result;
  }

  async function observeEffect(action, context, writesRef) {
    let result;
    try {
      result = await invoke(effects[action], effects, Object.freeze(context));
    } catch (error) {
      throw stepFailure(error, writesRef.value);
    }
    const fields = dataFields(result, ['evidence', 'writes', 'ambiguous']);
    if (fields === null || !Number.isSafeInteger(fields.writes) || fields.writes < 0 || typeof fields.ambiguous !== 'boolean') {
      throw failure('SERVICE_PENDING', writesRef.value, true);
    }
    writesRef.value = addWrites(writesRef.value, fields.writes);
    if (fields.ambiguous) throw failure('SERVICE_PENDING', writesRef.value, true);
    try { return freezeTree(cloneJson(fields.evidence)); }
    catch { throw failure('SERVICE_PENDING', writesRef.value, true); }
  }

  async function persistProposal({ session, document, retained, pendingDocument, writesRef }) {
    const pending = parseCanonicalJsonBytes(pendingDocument, LIMITS);
    const entry = pending.entries.at(-1);
    if (!entry || typeof entry.transactionFingerprint !== 'string' || !HASH.test(entry.transactionFingerprint)) {
      throw failure('SERVICE_PENDING', writesRef.value, true);
    }
    const pendingCommitment = pendingRetention(retained, entry.transactionFingerprint);
    const headBytes = headLinuxSuccessorEntry(pendingDocument, pendingCommitment);
    const head = parseCanonicalJsonBytes(headBytes, LIMITS);
    const durableDocument = publishedDocument(pendingDocument, headBytes);
    const durableRetained = publishedRetention(retained, head);
    inspectLinuxSuccessorJournal(durableDocument, durableRetained);

    let appended;
    try {
      appended = await session.appendEntry(canonicalJsonBytes(entry, LIMITS), headBytes);
    } catch (error) {
      throw stepFailure(error, writesRef.value);
    }
    const appendResult = dataFields(appended, ['sequence', 'writes']);
    const parsedDurable = parseCanonicalJsonBytes(durableDocument, LIMITS);
    const expectedSequence = parsedDurable.anchor.snapshot.journalEntries.length + parsedDurable.entries.length;
    if (appendResult === null || appendResult.sequence !== expectedSequence ||
        !Number.isSafeInteger(appendResult.writes) || appendResult.writes < 0) {
      throw failure('SERVICE_PENDING', writesRef.value, true);
    }
    writesRef.value = addWrites(writesRef.value, appendResult.writes);

    try {
      const reread = session.readJournal();
      if (!controlMatches(reread, durableDocument)) throw failure('SERVICE_PENDING', writesRef.value, true);
      inspectLinuxSuccessorJournal(durableDocument, durableRetained);
    } catch (error) {
      throw safeFailure(error, writesRef.value);
    }
    return { document: durableDocument, retained: durableRetained };
  }

  // Recovery starts only from a checkpoint the observer sealed for this exact
  // head. Without that receipt the stop is not a planned hand-over.
  async function sealCheckpoint({ request, authority, session, point, document }) {
    const { headFingerprint } = parseCanonicalJsonBytes(document, LIMITS).head;
    const sealed = dataFields(await invoke(config.checkpoint, config, Object.freeze({
      request, authority, session: scopedSession(session), point, headFingerprint,
    })), ['point', 'headFingerprint', 'headSha256', 'durable']);
    if (sealed === null || sealed.point !== point || sealed.headFingerprint !== headFingerprint ||
        typeof sealed.headSha256 !== 'string' || !HASH.test(sealed.headSha256) || sealed.durable !== true) throw failure();
  }

  async function executeJournal({ request, authority, session, journalOperation, stopPoint, authorityFingerprint,
    publicationRevalidation = null, handoverCommit = null, expectedNext = null, priorWrites = 0 }) {
    const writesRef = { value: priorWrites };
    const protect = (action) => {
      try { return action(); } catch (error) { throw safeFailure(error, writesRef.value); }
    };
    const protectAsync = async (action) => {
      try { return await action(); } catch (error) { throw safeFailure(error, writesRef.value); }
    };
    let { document, retained } = await protectAsync(() => readState(request, authority, session));
    let actualNext = protect(() => nextLinuxSuccessorStep(document, retained));
    if (expectedNext !== null && (actualNext === null || canonicalJsonHash(actualNext, LIMITS) !== canonicalJsonHash(expectedNext, LIMITS))) {
      throw failure('SERVICE_PENDING', writesRef.value, false);
    }
    const resuming = operation === 'recover';
    if (resuming !== (expectedNext !== null) || resuming !== (handoverCommit !== null) ||
        (!resuming && actualNext !== null)) {
      // An open transaction is not a continuation token. Only the gated
      // recovery path may resume one, and it must match an R1/R2 checkpoint.
      throw failure('SERVICE_PENDING', writesRef.value, false);
    }

    let started = resuming;
    for (;;) {
      actualNext = protect(() => nextLinuxSuccessorStep(document, retained));
      if (actualNext === null) {
        if (started) throw failure('SERVICE_PENDING', writesRef.value, false);
        const plan = dataFields(await protectAsync(() => invoke(config.preparePlan, config, Object.freeze({
          request, authority, session: scopedSession(session), operation: journalOperation,
          document: Buffer.from(document), retained: Buffer.from(retained),
        }))), ['transactionId', 'transactionNonce', 'authorityFingerprint', 'candidate', 'suppressedCandidate', 'afterResource']);
        if (plan === null || plan.authorityFingerprint !== authorityFingerprint) throw failure('SERVICE_PENDING', writesRef.value, false);
        const step = Object.freeze({ operation: journalOperation, serviceGeneration: nextGeneration(document),
          transactionId: plan.transactionId, transactionNonce: plan.transactionNonce, ordinal: 0,
          action: 'prepared', substep: 'none', expected: null });
        protect(() => assertControl(session, document));
        const digest = await protectAsync(() => fenceFor({ request, authority, session, operation: journalOperation, step, evidence: null,
          document, retained, publicationRevalidation, handoverCommit }));
        const pendingDocument = protect(() => planLinuxSuccessorTransaction(document, retained, {
          ...plan, fenceHeadSha256: digest, operation: journalOperation,
        }));
        ({ document, retained } = await protectAsync(() => persistProposal({ session, document, retained, pendingDocument, writesRef })));
        started = true;
        continue;
      }

      if (!started) throw failure('SERVICE_PENDING', writesRef.value, false);
      if (actualNext.operation !== journalOperation) throw failure('SERVICE_PENDING', writesRef.value, false);
      protect(() => assertControl(session, document));
      let evidence = null;
      if (actualNext.substep === 'observed' && actualNext.action !== 'committed') {
        evidence = await observeEffect(actualNext.action, {
          request, authority, session: scopedSession(session), operation: journalOperation, step: actualNext,
          document: Buffer.from(document), retained: Buffer.from(retained), publicationRevalidation, handoverCommit,
        }, writesRef);
        // Effects may inspect other CONTROL objects; re-establish the complete
        // journal prefix immediately before taking the fence and writing.
        protect(() => assertControl(session, document));
      }
      const digest = await protectAsync(() => fenceFor({ request, authority, session, operation: journalOperation, step: actualNext,
        evidence, document, retained, publicationRevalidation, handoverCommit }));
      const pendingDocument = protect(() => appendLinuxSuccessorEntry(document, retained, {
        fenceHeadSha256: digest,
        ...(actualNext.substep === 'observed' && actualNext.action !== 'committed' ? { evidence } : {}),
      }));
      ({ document, retained } = await protectAsync(() => persistProposal({ session, document, retained, pendingDocument, writesRef })));

      if (journalOperation === 'update' && actualNext.substep === 'observed' &&
          ((stopPoint === 'R1' && actualNext.action === 'publish-release') ||
           (stopPoint === 'R2' && actualNext.action === 'stop-old'))) {
        await protectAsync(() => sealCheckpoint({ request, authority, session, point: stopPoint, document }));
        throw failure('SERVICE_PENDING', writesRef.value, false);
      }
      if (actualNext.action === 'committed' && actualNext.substep === 'observed') {
        return { document, retained, writes: writesRef.value };
      }
    }
  }

  async function executeOperation(request, authority) {
    try {
      const delegated = dataFields(await invoke(config.delegation, config, Object.freeze({ request, authority })),
        ['authorityFingerprint', 'stopPoint']);
      if (delegated === null || typeof delegated.authorityFingerprint !== 'string' || !HASH.test(delegated.authorityFingerprint) ||
          !['none', 'R1', 'R2'].includes(delegated.stopPoint) ||
          (operation !== 'update' && delegated.stopPoint !== 'none')) throw failure('SERVICE_ACCESS_DENIED', 0, false);
      return await withSession(Object.freeze({ request, authority, operation }), async (session) => {
        const result = await executeJournal({ request, authority, session, journalOperation: operation,
          stopPoint: delegated.stopPoint, authorityFingerprint: delegated.authorityFingerprint });
        const final = parseCanonicalJsonBytes(result.document, LIMITS).entries.at(-1);
        if (!final || final.action !== 'committed' || final.operation !== operation) {
          throw failure('SERVICE_PENDING', result.writes, true);
        }
        return Object.freeze({ operation, transactionId: final.transactionId,
          transactionFingerprint: final.transactionFingerprint, serviceGeneration: final.serviceGeneration,
          writes: result.writes });
      });
    } catch (error) {
      throw safeFailure(error, 0);
    }
  }

  if (operation !== 'recover') {
    return Object.freeze({ [operation]: Object.freeze(async function run(request, authority) {
      if (arguments.length !== 2) throw failure('SERVICE_ACCESS_DENIED', 0, false);
      return executeOperation(request, authority);
    }) });
  }

  let precheck = null;
  let authorization = null;
  let predecessorRetirement = null;
  let lockedSession = null;
  let lockedRevalidation = null;
  let withSessionCalled = false;
  let handoverCommitAttempted = false;
  const revalidations = new WeakMap();

  const readRecoveryBoundary = async ({ request, authority, checkpoint, session }) =>
    invoke(recovery.readBoundary, recovery, Object.freeze({ request, authority, checkpoint,
      session: session === null ? null : scopedSession(session) }));
  const readHandoverBoundary = async ({ request, authority, checkpoint, authorization: accepted,
    predecessorRetirement: retirement, session, expectedRetirementFenceSha256 }) =>
    invoke(recovery.readHandoverBoundary, recovery, Object.freeze({ request, authority, checkpoint,
      authorization: accepted, predecessorRetirement: retirement,
      session: session === null ? null : scopedSession(session), expectedRetirementFenceSha256 }));

  const precheckRecovery = Object.freeze(async function precheckRecovery(request, authority) {
    if (arguments.length !== 2 || precheck !== null) throw failure('SERVICE_ACCESS_DENIED', 0, false);
    try {
      const boundary = await readRecoveryBoundary({ request, authority, checkpoint: null, session: null });
      const checked = inspectLinuxSuccessorRecoveryBoundary(boundary);
      precheck = Object.freeze({ scope: checked.scope, point: checked.point, next: checked.next,
        headFingerprint: checked.headFingerprint, writes: 0 });
      return precheck;
    } catch (error) {
      throw safeFailure(error, 0);
    }
  });

  const authenticateRecoveryDelegation = Object.freeze(async function authenticateRecoveryDelegation(inputValue) {
    const fields = dataFields(inputValue, ['request', 'authority', 'checkpoint']);
    if (fields === null || precheck === null || authorization !== null || fields.checkpoint.point !== precheck.point ||
        fields.checkpoint.headFingerprint !== precheck.headFingerprint) throw failure('SERVICE_ACCESS_DENIED', 0, false);
    try {
      const accepted = await invoke(recovery.authenticateDelegation, recovery, Object.freeze({
        request: fields.request, authority: fields.authority, checkpoint: fields.checkpoint,
      }));
      const grant = dataFields(accepted, ['stopPoint', 'delegationSha256', 'transactionId', 'acceptServiceDisruption'], true);
      if (grant === null || grant.stopPoint !== 'none' || typeof grant.delegationSha256 !== 'string' ||
          !HASH.test(grant.delegationSha256) || grant.transactionId !== precheck.next.transactionId ||
          grant.acceptServiceDisruption !== true) throw failure('SERVICE_PENDING', 0, true);
      authorization = accepted;
      return accepted;
    } catch (error) {
      throw safeFailure(error, 0);
    }
  });

  const confirmPredecessorRetirement = Object.freeze(async function confirmPredecessorRetirement(inputValue) {
    const fields = dataFields(inputValue, ['request', 'authority', 'checkpoint', 'authorization']);
    if (fields === null || precheck === null || authorization !== fields.authorization || predecessorRetirement !== null) {
      throw failure('SERVICE_ACCESS_DENIED', 0, false);
    }
    try {
      const boundary = await readHandoverBoundary({ request: fields.request, authority: fields.authority,
        checkpoint: fields.checkpoint, authorization: fields.authorization, predecessorRetirement: null,
        session: null, expectedRetirementFenceSha256: undefined });
      const checked = inspectLinuxSuccessorHandoverBoundary(boundary);
      if (checked.point !== precheck.point || checked.checkpointHeadFingerprint !== precheck.headFingerprint ||
          checked.headSha256 !== checked.casHeadSha256 || !HASH.test(checked.casHeadSha256 ?? '')) throw failure();
      predecessorRetirement = checked;
      return checked;
    } catch (error) {
      throw safeFailure(error, 0);
    }
  });

  const withRecoverySession = Object.freeze(async function withRecoverySession(context, resume) {
    const fields = dataFields(context, ['request', 'authority', 'checkpoint', 'authorization', 'predecessorRetirement']);
    if (arguments.length !== 2 || fields === null || typeof resume !== 'function' || types.isProxy(resume) ||
        precheck === null || authorization !== fields.authorization || predecessorRetirement !== fields.predecessorRetirement ||
        withSessionCalled) throw failure('SERVICE_ACCESS_DENIED', 0, false);
    withSessionCalled = true;
    let callbacks = 0;
    let callbackResult;
    const run = async (session) => {
      callbacks += 1;
      if (callbacks !== 1) throw failure();
      lockedSession = session;
      callbackResult = await resume(session);
      return callbackResult;
    };
    Object.freeze(run);
    try {
      const returned = await invoke(config.withSession, config, Object.freeze({ ...fields, operation: 'recover' }), run);
      if (callbacks !== 1 || returned !== callbackResult) {
        throw failure('SERVICE_PENDING', reportedWrites(callbackResult), true);
      }
      return callbackResult;
    } catch (error) {
      throw safeFailure(error, 0);
    }
  });

  const revalidateRecoveryCheckpoint = Object.freeze(async function revalidateRecoveryCheckpoint(inputValue) {
    const fields = dataFields(inputValue, ['request', 'authority', 'checkpoint', 'authorization', 'predecessorRetirement', 'session']);
    if (fields === null || fields.session !== lockedSession || fields.authorization !== authorization ||
        fields.predecessorRetirement !== predecessorRetirement || lockedRevalidation !== null || handoverCommitAttempted) {
      throw failure('SERVICE_ACCESS_DENIED', 0, false);
    }
    let committedWrites = 0;
    try {
      const boundary = await readRecoveryBoundary({ request: fields.request, authority: fields.authority,
        checkpoint: fields.checkpoint, session: fields.session });
      const checked = inspectLinuxSuccessorRecoveryBoundary(boundary);
      const expected = { scope: precheck.scope, point: precheck.point, next: precheck.next,
        headFingerprint: precheck.headFingerprint };
      if (!checkpointMatches(checked, expected)) throw failure('SERVICE_PENDING', 0, false);
      const state = await readState(fields.request, fields.authority, fields.session);
      const boundaryFields = dataFields(boundary, ['machine', 'boot', 'sampler', 'checkpoint', 'verifiedG1MarkerSha256',
        'originalDelegationBytes', 'requestBytes', 'control', 'records', 'headSha256']);
      const fixedCheckpoint = boundaryFields === null ? null
        : dataFields(boundaryFields.checkpoint, ['point', 'journal', 'fenceHeadSha256', 'predecessor']);
      const pinnedJournal = fixedCheckpoint === null ? null : dataFields(fixedCheckpoint.journal, ['document', 'retained']);
      if (pinnedJournal === null || !copyBytes(pinnedJournal.document)?.equals(state.document) ||
          !copyBytes(pinnedJournal.retained)?.equals(state.retained)) throw failure('SERVICE_PENDING', 0, false);

      const handoverInput = await readHandoverBoundary({ request: fields.request, authority: fields.authority,
        checkpoint: fields.checkpoint, authorization: fields.authorization,
        predecessorRetirement: fields.predecessorRetirement, session: fields.session,
        expectedRetirementFenceSha256: predecessorRetirement.retirementFenceSha256 });
      const handover = inspectLinuxSuccessorHandoverBoundary(handoverInput);
      if (!sameHandoverRetirement(predecessorRetirement, handover) ||
          !observerChainExtends(handoverInput, predecessorRetirement)) {
        throw failure('SERVICE_PENDING', 0, false);
      }

      handoverCommitAttempted = true;
      const handoverCommitResult = await invoke(recovery.commitHandover, recovery, Object.freeze({
        request: fields.request, authority: fields.authority, checkpoint: fields.checkpoint,
        authorization: fields.authorization, predecessorRetirement: fields.predecessorRetirement,
        session: scopedSession(fields.session), expectedHeadSha256: handover.casHeadSha256,
      }));
      // Background samples keep extending the chain, so the record's actual
      // predecessor may be later than the head verified under these locks.
      const committedFields = dataFields(handoverCommitResult, ['scope', 'point', 'expectedHeadSha256', 'previousHeadSha256', 'headSha256',
        'recoveryDelegationSha256', 'retirementFenceSha256', 'durable', 'writes', 'ambiguous'], true);
      if (committedFields === null || committedFields.scope !== 'recovery-handover-committed' ||
          committedFields.point !== precheck.point || committedFields.expectedHeadSha256 !== handover.casHeadSha256 ||
          typeof committedFields.previousHeadSha256 !== 'string' || !HASH.test(committedFields.previousHeadSha256) ||
          typeof committedFields.headSha256 !== 'string' || !HASH.test(committedFields.headSha256) ||
          committedFields.headSha256 === committedFields.previousHeadSha256 ||
          committedFields.recoveryDelegationSha256 !== authorization.delegationSha256 ||
          committedFields.retirementFenceSha256 !== predecessorRetirement.retirementFenceSha256 ||
          committedFields.durable !== true || !Number.isSafeInteger(committedFields.writes) || committedFields.writes < 1 ||
          committedFields.ambiguous !== false) {
        throw failure('SERVICE_PENDING', reportedWrites(handoverCommitResult), true);
      }
      committedWrites = committedFields.writes;
      const handoverCommit = freezeTree(cloneJson(committedFields));

      let publicationRevalidation = null;
      if (precheck.point === 'R1') {
        const expectedPublications = r1PublicationExpectation(state.document);
        // This bound dependency performs the full original and candidate
        // publication inspections under the locked session and reports only
        // the exact journal-bound result accepted below.
        const verified = await invoke(recovery.revalidatePublications, recovery, Object.freeze({
          request: fields.request, authority: fields.authority, checkpoint: fields.checkpoint,
          authorization: fields.authorization, session: scopedSession(fields.session),
          journal: state, expected: expectedPublications,
        }));
        const checkedPublication = dataFields(verified, ['scope', 'transactionId', 'transactionNonce',
          'originalBindingFingerprint', 'candidateBindingFingerprint', 'originalVerified', 'candidateVerified']);
        if (checkedPublication === null || checkedPublication.scope !== 'r1-publications-revalidated' ||
            checkedPublication.transactionId !== expectedPublications.transactionId ||
            checkedPublication.transactionNonce !== expectedPublications.transactionNonce ||
            checkedPublication.originalBindingFingerprint !== expectedPublications.originalBindingFingerprint ||
            checkedPublication.candidateBindingFingerprint !== expectedPublications.candidateBindingFingerprint ||
            checkedPublication.originalVerified !== true || checkedPublication.candidateVerified !== true) {
          throw failure('SERVICE_PENDING', 0, true);
        }
        publicationRevalidation = freezeTree(cloneJson(checkedPublication));
      }
      lockedRevalidation = Object.freeze({ scope: 'locked-checkpoint-revalidated', point: checked.point,
        headFingerprint: checked.headFingerprint, next: checked.next, retirementFenceSha256: handover.retirementFenceSha256,
        handoverCommit, publicationRevalidation });
      revalidations.set(lockedRevalidation, { session: fields.session, state, handoverCommit, publicationRevalidation,
        priorWrites: committedFields.writes });
      return lockedRevalidation;
    } catch (error) {
      throw safeFailure(error, committedWrites);
    }
  });

  const resumeRecovery = Object.freeze(async function resumeRecovery(inputValue) {
    const fields = dataFields(inputValue, ['request', 'authority', 'checkpoint', 'authorization',
      'predecessorRetirement', 'revalidation', 'session']);
    const verified = fields === null ? null : revalidations.get(fields.revalidation);
    if (fields === null || verified === undefined || verified.session !== fields.session || fields.session !== lockedSession ||
        fields.authorization !== authorization || fields.predecessorRetirement !== predecessorRetirement ||
        fields.checkpoint.point !== precheck.point) throw failure('SERVICE_ACCESS_DENIED', 0, false);
    revalidations.delete(fields.revalidation);
    try {
      const result = await executeJournal({ request: fields.request, authority: fields.authority, session: fields.session,
        journalOperation: 'update', stopPoint: 'none', authorityFingerprint: null,
        publicationRevalidation: verified.publicationRevalidation, handoverCommit: verified.handoverCommit,
        expectedNext: precheck.next, priorWrites: verified.priorWrites });
      const final = parseCanonicalJsonBytes(result.document, LIMITS).entries.at(-1);
      if (!final || final.action !== 'committed' || final.operation !== 'update' ||
          final.transactionId !== fields.request.expected.transactionId) throw failure('SERVICE_PENDING', result.writes, true);
      return Object.freeze({ assurance: 'sampled', continuation: 'complete', result: Object.freeze({
        operation: 'recover', transactionId: final.transactionId,
        transactionFingerprint: final.transactionFingerprint, writes: result.writes,
      }) });
    } catch (error) {
      throw safeFailure(error, 0);
    }
  });

  return Object.freeze({ precheckRecovery, authenticateRecoveryDelegation, confirmPredecessorRetirement,
    withRecoverySession, revalidateRecoveryCheckpoint, resumeRecovery });
}

/**
 * Build a frozen operation-scoped host for the reviewed management copy.
 * Normal options bind `withSession`, `readJournalState`, `fence`, `effects`,
 * `delegation`, and `preparePlan`, and for update also `checkpoint`, which must
 * return the observer's durable receipt; recovery replaces those with the
 * `recovery` boundary/authentication/revalidation dependencies. Each effect
 * returns `{ evidence, writes, ambiguous }`; no omitted effect is a no-op.
 * Recovery's `commitHandover` is sent once. The observer appends it only if
 * `expectedHeadSha256` is in its chain with nothing but complete sample/excerpt
 * pairs after it, and rereads durably before returning the bound receipt.
 * Callbacks receive a session view without `readJournal`, `appendEntry`, or
 * `close`; the host is the sole journal writer and session closer.
 * `withSession(context, callback)` must hold the exclusive session until its
 * one callback completes and close it on every exit.
 */
export function createLinuxSuccessorExecutionHost(input) {
  try {
    return createHost(input);
  } catch (error) {
    if (error instanceof TypeError) throw error;
    throw new TypeError('invalid Linux successor execution host');
  }
}
