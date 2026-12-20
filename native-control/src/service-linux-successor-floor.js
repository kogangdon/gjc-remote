import { createHash } from 'node:crypto';
import { types } from 'node:util';
import {
  canonicalJsonBytes,
  canonicalJsonHash,
  isHex64,
  parseCanonicalJsonBytes,
} from '@gjc-remote/shared/strict-json';
import {
  buildServiceFloorHistoryIntent,
  buildServiceFloorHistoryState,
  buildServiceFloorWitness,
  buildServiceSequenceFloor,
  serviceNativeIdentityFingerprint,
  validateLinuxPackageJournalPrefix,
  validateServiceJournalHead,
  validateServiceTransaction,
  validateServiceFloorHistoryIntent,
  validateServiceFloorHistoryState,
  validateServiceFloorWitness,
  validateServiceKey,
  validateServiceNativeFileFacts,
  validateServiceNativeIdentity,
  validateServiceSequenceFloor,
} from '@gjc-remote/shared/service-lifecycle-envelope';

// Split floor transition of the private Linux successor: revision r3 reserves
// sequence 16, revision r4 commits it. Each revision is the stock store's
// six-step transition (history directory, intent, intent witness, floor,
// stable witness, state) performed through one CONTROL session. No repair, no
// resume, no retry and no removal: any failure leaves the physical state as is.

const CODE = 'SERVICE_LINUX_SUCCESSOR_FLOOR_REFUSED';
const SCOPE = 'application:linux:x64';
const PREFIX = 'application-linux-x64';
const COMMITTED_SEQUENCE = 15;
const TARGET_SEQUENCE = 16;
const LIMITS = Object.freeze({ maxBytes: 1024 * 1024, maxDepth: 64, maxNodes: 10000 });
const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const NONCE = /^[0-9a-f]{32}$/;
const HISTORY_NAME = /^application-linux-x64-r(?:(0{16})-bootstrap|((?!0{16})[0-9]{16})-(reserve|commit|abandon)-([0-9a-f]{64})-(.+))$/;
const SESSION_METHODS = ['readFloorBindings', 'readJournal', 'readRecord', 'listFloorHistory', 'listFloorHistoryFiles',
  'readFloorHistory', 'createFloorHistory', 'publishRecord', 'publishFloorHistory'];

class Failure extends Error {}

function exactData(value, keys) {
  return value !== null && typeof value === 'object' && !types.isProxy(value) &&
    Object.getPrototypeOf(value) === Object.prototype && Reflect.ownKeys(value).length === keys.length &&
    keys.every((key) => {
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      return descriptor !== undefined && descriptor.enumerable && Object.hasOwn(descriptor, 'value');
    });
}

function check(condition) {
  if (!condition) throw new Failure('floor');
}

function refusal(run) {
  return Object.assign(new Error(CODE), {
    code: CODE, writes: run.writes, ambiguous: run.ambiguous || run.writes > 0,
  });
}

// Every session call goes through here so that the writes of a failing call
// and the session's own ambiguity report are counted exactly once.
function call(run, operation) {
  try {
    return operation();
  } catch (error) {
    const writes = error?.writes;
    if (Number.isSafeInteger(writes) && writes > 0) run.writes += writes;
    if (error?.ambiguous === true) run.ambiguous = true;
    throw new Failure('session');
  }
}

function countWrites(run, result) {
  const writes = result.writes;
  if (!Number.isSafeInteger(writes) || writes < 1) {
    run.ambiguous = true;
    throw new Failure('write count');
  }
  run.writes += writes;
}

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const same = (left, right) => canonicalJsonHash(left, LIMITS) === canonicalJsonHash(right, LIMITS);
const clone = (value) => parseCanonicalJsonBytes(canonicalJsonBytes(value, LIMITS), LIMITS);
const encode = (value) => canonicalJsonBytes(value, LIMITS);

function checkTransaction(value) {
  check(exactData(value, ['transactionId', 'transactionNonce', 'transactionFingerprint']) &&
    typeof value.transactionId === 'string' && SAFE_ID.test(value.transactionId) &&
    typeof value.transactionNonce === 'string' && NONCE.test(value.transactionNonce) &&
    isHex64(value.transactionFingerprint));
  return value;
}

function checkSession(session) {
  check(!types.isProxy(session) && SESSION_METHODS.every((method) => typeof session[method] === 'function'));
  return session;
}

function historyName(revision, action, transactionFingerprint, serviceKey) {
  const prefix = `${PREFIX}-r${String(revision).padStart(16, '0')}`;
  if (revision === 0) return `${prefix}-bootstrap`;
  validateServiceKey(serviceKey);
  return `${prefix}-${action}-${transactionFingerprint}-${serviceKey}`;
}

// Names come from the session's own pattern; anything else is refused.
function parseHistoryName(name) {
  const match = HISTORY_NAME.exec(name);
  if (match[1] !== undefined) return { revision: 0, action: null, transactionFingerprint: null, serviceKey: null };
  validateServiceKey(match[5]);
  return { revision: Number(match[2]), action: match[3], transactionFingerprint: match[4], serviceKey: match[5] };
}

// Both readers answer {present:false} or {present:true, bytes, facts}; null is absence.
function fileResult(result) {
  if (result.present === false) return null;
  check(result.present === true);
  const { bytes, facts } = result;
  check(Buffer.isBuffer(bytes));
  validateServiceNativeFileFacts(facts, 'linux');
  check(facts.size === bytes.length && facts.sha256 === sha256(bytes));
  return { bytes, facts };
}

function parseRead(read, validator) {
  check(read !== null);
  const value = parseCanonicalJsonBytes(read.bytes, LIMITS);
  validator(value);
  return { value, bytes: read.bytes, facts: read.facts };
}

function readFloorBindings(run, session) {
  const bindings = call(run, () => session.readFloorBindings());
  check(exactData(bindings, ['rootBindingFingerprint', 'registrationFingerprint']) &&
    isHex64(bindings.rootBindingFingerprint) && isHex64(bindings.registrationFingerprint));
  return bindings;
}

function readG1Journal(run, session) {
  const journal = call(run, () => session.readJournal());
  check(exactData(journal, ['head', 'entries', 'pending']) && journal.pending === null &&
    Array.isArray(journal.entries) && !types.isProxy(journal.entries) &&
    (journal.entries.length === 35 || journal.entries.length === 38));

  const readRecord = (record, validator) => {
    check(exactData(record, ['bytes', 'facts']) && Buffer.isBuffer(record.bytes));
    validateServiceNativeFileFacts(record.facts, 'linux');
    check(record.facts.size === record.bytes.length && record.facts.sha256 === sha256(record.bytes));
    const value = parseCanonicalJsonBytes(record.bytes, LIMITS);
    validator(value);
    return value;
  };
  const transactions = journal.entries.map((entry, index) => {
    check(exactData(entry, ['sequence', 'bytes', 'facts']) && entry.sequence === index + 1);
    return readRecord({ bytes: entry.bytes, facts: entry.facts }, validateServiceTransaction);
  });
  validateLinuxPackageJournalPrefix(transactions);
  const initial = transactions[0];
  const identity = (transaction) => {
    const { phase, substep, publicationEvidence, previousJournalFingerprint, transactionFingerprint, ...fields } = transaction;
    return fields;
  };
  check(transactions.at(-1).phase === 'committed' && transactions.at(-1).substep === 'observed' &&
    transactions.every((transaction) => same(identity(transaction), identity(initial))));
  const head = readRecord(journal.head, validateServiceJournalHead);
  check(head.sequence === transactions.length);
  const latest = transactions.at(-1);
  check(head.serviceKey === latest.serviceKey && head.component === latest.component &&
    head.platform === latest.platform && head.architecture === latest.architecture &&
    head.serviceGeneration === latest.serviceGeneration && head.transactionId === latest.transactionId &&
    head.transactionNonce === latest.transactionNonce && head.transactionFingerprint === latest.transactionFingerprint &&
    head.previousJournalFingerprint === latest.previousJournalFingerprint);
  return transactions;
}

function readRecord(run, session, name, validator) {
  const read = fileResult(call(run, () => session.readRecord(name)));
  return parseRead(read, validator);
}

function readHistoryFile(run, session, name, file, validator) {
  const read = fileResult(call(run, () => session.readFloorHistory(name, file)));
  return read === null ? null : parseRead(read, validator);
}

function listHistory(run, session) {
  const listing = call(run, () => session.listFloorHistory());
  check(Array.isArray(listing) && !types.isProxy(listing));
  const entries = [];
  for (const item of listing) {
    check(exactData(item, ['name', 'identity']));
    validateServiceNativeIdentity(item.identity, 'linux', 'service-control-directory');
    entries.push({ name: item.name, identity: item.identity, ...parseHistoryName(item.name) });
  }
  return entries.sort((left, right) => left.revision - right.revision);
}

function listHistoryFiles(run, session, entry) {
  const listing = call(run, () => session.listFloorHistoryFiles(entry.name));
  check(Array.isArray(listing) && !types.isProxy(listing));
  const files = [];
  for (const item of listing) {
    check(exactData(item, ['name', 'identity']) && typeof item.name === 'string');
    validateServiceNativeIdentity(item.identity, 'linux', 'service-control-file');
    files.push(item);
  }
  files.sort((left, right) => (left.name < right.name ? -1 : left.name > right.name ? 1 : 0));
  const expected = entry.revision === 0 ? ['state.json'] : ['intent.json', 'state.json'];
  check(files.length === expected.length && files.every((item, index) => item.name === expected[index]));
  return files;
}

function checkFileIdentity(identity, facts) {
  check(identity.device === facts.device && identity.inode === facts.inode && identity.mode === facts.mode &&
    identity.owner === facts.owner && identity.securitySha256 === facts.securitySha256);
}

function checkRecordFacts(facts, value) {
  const bytes = encode(value);
  check(facts.size === bytes.length && facts.sha256 === sha256(bytes));
}

function checkEntries(entries, floor, witness, bindings, journal) {
  check(entries.length > 0);
  const first = entries[0].state.value;
  check(first.rootBindingFingerprint === bindings.rootBindingFingerprint &&
    first.registrationFingerprint === bindings.registrationFingerprint);

  const initialFloor = buildServiceSequenceFloor({
    scope: SCOPE, revision: 0, historyEntryIdentityFingerprint: first.historyEntryIdentityFingerprint,
    previousHistoryStateFingerprint: null, highestReservedSequence: 0, highestReservedManifestFingerprint: null,
    committedSequence: 0, committedManifestFingerprint: null, committedPublicationFingerprint: null,
    committedTransactionId: null, committedTransactionNonce: null, committedTransactionFingerprint: null,
    activeReservation: null,
  });
  const initialWitness = buildServiceFloorWitness({
    scope: SCOPE, platform: 'linux', architecture: 'x64', rootBindingFingerprint: bindings.rootBindingFingerprint,
    revision: 0, historyEntryIdentityFingerprint: first.historyEntryIdentityFingerprint,
    previousHistoryStateFingerprint: null, state: 'stable', action: null, component: null, serviceKey: null,
    currentFloorFingerprint: initialFloor.floorFingerprint, intendedFloorFingerprint: null,
    transactionId: null, transactionNonce: null, transactionFingerprint: null,
  });
  check(first.floorFingerprint === initialFloor.floorFingerprint &&
    first.witnessFingerprint === initialWitness.witnessFingerprint &&
    first.floorRecordSha256 === canonicalJsonHash(initialFloor, LIMITS) &&
    first.witnessRecordSha256 === canonicalJsonHash(initialWitness, LIMITS));
  checkRecordFacts(first.floorFileFacts, initialFloor);
  checkRecordFacts(first.witnessFileFacts, initialWitness);

  let previous = null;
  let component = null;
  for (const entry of entries) {
    const state = entry.state.value;
    const intent = entry.intent?.value ?? null;
    const identityFingerprint = serviceNativeIdentityFingerprint(entry.identity, 'linux', 'service-control-directory');
    const context = {
      scope: SCOPE, platform: 'linux', architecture: 'x64',
      rootBindingFingerprint: bindings.rootBindingFingerprint, registrationFingerprint: bindings.registrationFingerprint,
      revision: entry.revision, action: entry.action, previousHistoryStateFingerprint: previous?.stateFingerprint ?? null,
      serviceKey: entry.serviceKey, transactionFingerprint: entry.transactionFingerprint,
      historyEntryIdentityFingerprint: identityFingerprint,
    };
    const checkContext = (record) => {
      for (const [key, value] of Object.entries(context)) check(record[key] === value);
      check(same(record.historyEntryIdentity, entry.identity));
      check(record.historyEntryIdentity.owner === entry.identity.owner);
    };
    checkContext(state);
    check((entry.revision === 0) === (intent === null));
    check(state.floorFileFacts.owner === entry.identity.owner && state.witnessFileFacts.owner === entry.identity.owner);
    if (intent === null) {
      check(state.component === null && state.transactionId === null && state.transactionNonce === null &&
        state.intentFingerprint === null);
    }
    if (intent !== null) {
      checkContext(intent);
      check(state.intentFingerprint === intent.intentFingerprint &&
        state.action === intent.action && state.component === intent.component && state.serviceKey === intent.serviceKey &&
        state.transactionId === intent.transactionId && state.transactionNonce === intent.transactionNonce &&
        state.transactionFingerprint === intent.transactionFingerprint &&
        state.floorFingerprint === intent.intendedFloor.floorFingerprint &&
        state.witnessFingerprint === intent.stableWitness.witnessFingerprint &&
        state.floorRecordSha256 === canonicalJsonHash(intent.intendedFloor, LIMITS) &&
        state.witnessRecordSha256 === canonicalJsonHash(intent.stableWitness, LIMITS));
      check(intent.component !== null && typeof intent.component === 'string');
      component ??= intent.component;
      check(intent.component === component);
      check(intent.intendedFloor.scope === SCOPE && intent.intendedFloor.revision === entry.revision &&
        intent.intendedFloor.historyEntryIdentityFingerprint === identityFingerprint &&
        intent.intendedFloor.previousHistoryStateFingerprint === (previous?.stateFingerprint ?? null));
      check(intent.intendedWitness.scope === SCOPE && intent.intendedWitness.platform === 'linux' &&
        intent.intendedWitness.architecture === 'x64' &&
        intent.intendedWitness.rootBindingFingerprint === bindings.rootBindingFingerprint &&
        intent.intendedWitness.revision === entry.revision &&
        intent.intendedWitness.historyEntryIdentityFingerprint === identityFingerprint &&
        intent.intendedWitness.previousHistoryStateFingerprint === (previous?.stateFingerprint ?? null) &&
        intent.intendedWitness.state === 'intent' && intent.intendedWitness.action === intent.action &&
        intent.intendedWitness.component === intent.component && intent.intendedWitness.serviceKey === intent.serviceKey &&
        intent.intendedWitness.transactionId === intent.transactionId &&
        intent.intendedWitness.transactionNonce === intent.transactionNonce &&
        intent.intendedWitness.transactionFingerprint === intent.transactionFingerprint &&
        intent.intendedWitness.currentFloorFingerprint === intent.previousFloorFingerprint &&
        intent.intendedWitness.intendedFloorFingerprint === intent.intendedFloor.floorFingerprint);
      check(intent.stableWitness.scope === SCOPE && intent.stableWitness.platform === 'linux' &&
        intent.stableWitness.architecture === 'x64' &&
        intent.stableWitness.rootBindingFingerprint === bindings.rootBindingFingerprint &&
        intent.stableWitness.revision === entry.revision &&
        intent.stableWitness.historyEntryIdentityFingerprint === identityFingerprint &&
        intent.stableWitness.previousHistoryStateFingerprint === (previous?.stateFingerprint ?? null) &&
        intent.stableWitness.state === 'stable' && intent.stableWitness.action === null &&
        intent.stableWitness.component === null && intent.stableWitness.serviceKey === null &&
        intent.stableWitness.currentFloorFingerprint === intent.intendedFloor.floorFingerprint &&
        intent.stableWitness.intendedFloorFingerprint === null && intent.stableWitness.transactionId === null &&
        intent.stableWitness.transactionNonce === null && intent.stableWitness.transactionFingerprint === null);
      checkRecordFacts(state.floorFileFacts, intent.intendedFloor);
      checkRecordFacts(state.witnessFileFacts, intent.stableWitness);
      if (previous !== null) {
        check(intent.previousHistoryStateFingerprint === previous.stateFingerprint &&
          intent.previousFloorFingerprint === previous.floorFingerprint &&
          intent.previousWitnessFingerprint === previous.witnessFingerprint &&
          intent.previousFloorRecordSha256 === previous.floorRecordSha256 &&
          intent.previousWitnessRecordSha256 === previous.witnessRecordSha256 &&
          same(intent.previousFloorFileFacts, previous.floorFileFacts) &&
          same(intent.previousWitnessFileFacts, previous.witnessFileFacts));
      }
    }
    for (const file of entry.files) {
      const read = file.name === 'intent.json' ? entry.intent : entry.state;
      check(read !== null);
      checkFileIdentity(file.identity, read.facts);
    }
    previous = state;
  }

  const newest = entries.at(-1);
  const recorded = newest.state.value;
  const intended = newest.intent.value;
  const [prepared, reserved] = journal;
  const reserveIntent = entries[1].intent.value;
  const commitIntent = entries[2].intent.value;
  const transactionMatches = (record, transaction) => record.component === transaction.component &&
    record.serviceKey === transaction.serviceKey && record.transactionId === transaction.transactionId &&
    record.transactionNonce === transaction.transactionNonce &&
    record.transactionFingerprint === transaction.transactionFingerprint;
  check(prepared.phase === 'prepared' && prepared.substep === 'none' && prepared.operation === 'install' &&
    prepared.serviceGeneration === 1 && prepared.platform === 'linux' && prepared.architecture === 'x64' &&
    prepared.previousJournalFingerprint === null && reserved.phase === 'sequence-reserved' &&
    reserved.substep === 'observed' && reserved.previousJournalFingerprint === prepared.transactionFingerprint &&
    reserved.schemaVersion === prepared.schemaVersion &&
    reserved.transactionId === prepared.transactionId && reserved.transactionNonce === prepared.transactionNonce &&
    reserved.component === prepared.component && reserved.serviceKey === prepared.serviceKey &&
    reserved.operation === prepared.operation && reserved.platform === prepared.platform &&
    reserved.architecture === prepared.architecture && reserved.serviceGeneration === prepared.serviceGeneration &&
    same(reserved.old, prepared.old) && same(reserved.candidate, prepared.candidate) &&
    same(reserved.transition, prepared.transition) && same(reserved.final, prepared.final) &&
    (prepared.schemaVersion !== 3 || (reserved.evidenceProfile === prepared.evidenceProfile &&
      same(reserved.publicationEvidence, prepared.publicationEvidence))));
  check(prepared.candidate.releaseSequence === COMMITTED_SEQUENCE &&
    isHex64(prepared.candidate.applicationManifestFingerprint) &&
    reserveIntent.action === 'reserve' && transactionMatches(reserveIntent, prepared) &&
    reserveIntent.intendedFloor.activeReservation !== null &&
    transactionMatches(reserveIntent.intendedFloor.activeReservation, prepared) &&
    reserveIntent.intendedFloor.activeReservation.sequence === prepared.candidate.releaseSequence &&
    reserveIntent.intendedFloor.activeReservation.manifestFingerprint === prepared.candidate.applicationManifestFingerprint &&
    reserveIntent.intendedFloor.highestReservedSequence === prepared.candidate.releaseSequence &&
    reserveIntent.intendedFloor.highestReservedManifestFingerprint === prepared.candidate.applicationManifestFingerprint &&
    reserveIntent.intendedFloor.committedSequence === 0);
  check(commitIntent.action === 'commit' && transactionMatches(commitIntent, reserved) &&
    commitIntent.previousFloorFingerprint === reserveIntent.intendedFloor.floorFingerprint &&
    commitIntent.intendedFloor.highestReservedSequence === reserveIntent.intendedFloor.highestReservedSequence &&
    commitIntent.intendedFloor.highestReservedManifestFingerprint === reserveIntent.intendedFloor.highestReservedManifestFingerprint &&
    commitIntent.intendedFloor.committedSequence === reserveIntent.intendedFloor.highestReservedSequence &&
    commitIntent.intendedFloor.committedManifestFingerprint === reserveIntent.intendedFloor.highestReservedManifestFingerprint &&
    commitIntent.intendedFloor.committedTransactionId === reserved.transactionId &&
    commitIntent.intendedFloor.committedTransactionNonce === reserved.transactionNonce &&
    commitIntent.intendedFloor.committedTransactionFingerprint === reserved.transactionFingerprint &&
    commitIntent.intendedFloor.activeReservation === null);
  check(floor.value.scope === SCOPE && floor.value.revision === newest.revision &&
    floor.value.historyEntryIdentityFingerprint === recorded.historyEntryIdentityFingerprint &&
    floor.value.previousHistoryStateFingerprint === recorded.previousHistoryStateFingerprint);
  const committedFields = ['committedSequence', 'committedManifestFingerprint', 'committedPublicationFingerprint',
    'committedTransactionId', 'committedTransactionNonce', 'committedTransactionFingerprint'];
  const sameCommittedTuple = (left, right) => committedFields.every((field) => left[field] === right[field]);
  if (newest.revision === 2) {
    check(same(floor.value, commitIntent.intendedFloor));
  } else {
    const reserveEntry = entries[3];
    const successorReserve = reserveEntry.intent.value;
    const reservedFloor = successorReserve.intendedFloor;
    const active = reservedFloor.activeReservation;
    check(successorReserve.action === 'reserve' && active !== null &&
      transactionMatches(successorReserve, active) &&
      active.sequence === reservedFloor.highestReservedSequence &&
      active.manifestFingerprint === reservedFloor.highestReservedManifestFingerprint &&
      sameCommittedTuple(reservedFloor, commitIntent.intendedFloor));
    if (newest.revision === 3) {
      check(same(floor.value, reservedFloor));
    } else {
      const successorCommit = entries[4].intent.value;
      const committedFloor = successorCommit.intendedFloor;
      check(successorCommit.action === 'commit' &&
        successorCommit.transactionId === active.transactionId &&
        successorCommit.transactionNonce === active.transactionNonce &&
        successorCommit.transactionFingerprint !== active.transactionFingerprint &&
        committedFloor.highestReservedSequence === reservedFloor.highestReservedSequence &&
        committedFloor.highestReservedManifestFingerprint === reservedFloor.highestReservedManifestFingerprint &&
        committedFloor.committedSequence === active.sequence &&
        committedFloor.committedManifestFingerprint === active.manifestFingerprint &&
        committedFloor.committedTransactionId === active.transactionId &&
        committedFloor.committedTransactionNonce === active.transactionNonce &&
        committedFloor.committedTransactionFingerprint === successorCommit.transactionFingerprint &&
        committedFloor.activeReservation === null && same(floor.value, committedFloor));
    }
  }
  check(witness.value.rootBindingFingerprint === bindings.rootBindingFingerprint &&
    witness.value.platform === 'linux' && witness.value.architecture === 'x64' &&
    witness.value.revision === newest.revision &&
    witness.value.historyEntryIdentityFingerprint === recorded.historyEntryIdentityFingerprint &&
    witness.value.previousHistoryStateFingerprint === recorded.previousHistoryStateFingerprint &&
    floor.value.floorFingerprint === intended.intendedFloor.floorFingerprint && same(floor.value, intended.intendedFloor) &&
    witness.value.witnessFingerprint === intended.stableWitness.witnessFingerprint &&
    same(witness.value, intended.stableWitness));
  check(same(recorded.floorFileFacts, floor.facts) && same(recorded.witnessFileFacts, witness.facts));
  check(recorded.floorFingerprint === floor.value.floorFingerprint &&
    recorded.witnessFingerprint === witness.value.witnessFingerprint &&
    recorded.floorRecordSha256 === canonicalJsonHash(floor.value, LIMITS) &&
    recorded.witnessRecordSha256 === canonicalJsonHash(witness.value, LIMITS));
}

function load(run, session, actions) {
  const bindings = readFloorBindings(run, session);
  const floor = readRecord(run, session, 'floor', validateServiceSequenceFloor);
  const witness = readRecord(run, session, 'floor-witness', validateServiceFloorWitness);
  const entries = listHistory(run, session);
  check(entries.map((entry) => `${entry.revision}:${entry.action}`).join() ===
    actions.map((action, index) => `${index}:${action}`).join());
  for (const entry of entries) {
    entry.files = listHistoryFiles(run, session, entry);
    entry.intent = readHistoryFile(run, session, entry.name, 'intent.json', validateServiceFloorHistoryIntent);
    entry.state = readHistoryFile(run, session, entry.name, 'state.json', validateServiceFloorHistoryState);
  }
  const journal = readG1Journal(run, session);
  checkEntries(entries, floor, witness, bindings, journal);
  return { floor, witness, entries };
}

function checkPublished(run, result, bytes, owner) {
  // A malformed answer to a mutating call cannot rule out that the write happened.
  run.ambiguous = true;
  check(exactData(result, ['facts', 'writes']));
  countWrites(run, result);
  validateServiceNativeFileFacts(result.facts, 'linux');
  check(result.facts.size === bytes.length && result.facts.sha256 === sha256(bytes) && result.facts.owner === owner);
  return result.facts;
}

// The six native writes of one revision, in the stock store's order. `fields`
// are the floor fields that do not depend on the new history directory.
function transition(run, session, current, action, transaction, fields) {
  const { floor, witness, entries } = current;
  const revision = entries.length;
  const previous = entries.at(-1).state.value;
  const { component, serviceKey } = entries.at(-1).intent.value;
  const owner = previous.floorFileFacts.owner;
  const name = historyName(revision, action, transaction.transactionFingerprint, serviceKey);

  const created = call(run, () => session.createFloorHistory(name));
  run.ambiguous = true;
  check(exactData(created, ['writes']));
  countWrites(run, created);
  const directory = listHistory(run, session).find((entry) => entry.name === name);
  check(directory.identity.owner === owner &&
    entries.every(({ identity }) => identity.device !== directory.identity.device || identity.inode !== directory.identity.inode));
  const historyEntryIdentityFingerprint = serviceNativeIdentityFingerprint(
    directory.identity, 'linux', 'service-control-directory');

  const next = buildServiceSequenceFloor({
    ...fields, scope: SCOPE, revision, historyEntryIdentityFingerprint,
    previousHistoryStateFingerprint: previous.stateFingerprint,
  });
  const witnessBase = {
    scope: SCOPE, platform: 'linux', architecture: 'x64', rootBindingFingerprint: previous.rootBindingFingerprint,
    revision, historyEntryIdentityFingerprint, previousHistoryStateFingerprint: previous.stateFingerprint,
  };
  const intendedWitness = buildServiceFloorWitness({
    ...witnessBase, state: 'intent', action, component, serviceKey,
    currentFloorFingerprint: floor.value.floorFingerprint, intendedFloorFingerprint: next.floorFingerprint,
    transactionId: transaction.transactionId, transactionNonce: transaction.transactionNonce,
    transactionFingerprint: transaction.transactionFingerprint,
  });
  const stableWitness = buildServiceFloorWitness({
    ...witnessBase, state: 'stable', action: null, component: null, serviceKey: null,
    currentFloorFingerprint: next.floorFingerprint, intendedFloorFingerprint: null,
    transactionId: null, transactionNonce: null, transactionFingerprint: null,
  });
  const intent = buildServiceFloorHistoryIntent({
    scope: SCOPE, platform: 'linux', architecture: 'x64', rootBindingFingerprint: previous.rootBindingFingerprint,
    registrationFingerprint: previous.registrationFingerprint, revision, action, component, serviceKey,
    transactionId: transaction.transactionId, transactionNonce: transaction.transactionNonce,
    transactionFingerprint: transaction.transactionFingerprint,
    historyEntryIdentity: clone(directory.identity), historyEntryIdentityFingerprint,
    previousHistoryStateFingerprint: previous.stateFingerprint,
    previousFloorFingerprint: floor.value.floorFingerprint, previousWitnessFingerprint: witness.value.witnessFingerprint,
    previousFloorRecordSha256: canonicalJsonHash(floor.value, LIMITS),
    previousWitnessRecordSha256: canonicalJsonHash(witness.value, LIMITS),
    previousFloorFileFacts: clone(floor.facts), previousWitnessFileFacts: clone(witness.facts),
    intendedFloor: next, intendedWitness, stableWitness,
  });

  const intentBytes = encode(intent);
  const intentFacts = checkPublished(run, call(run, () => session.publishFloorHistory(name, 'intent.json', intentBytes)),
    intentBytes, owner);
  const intendedWitnessBytes = encode(intendedWitness);
  const intendedWitnessFacts = checkPublished(run, call(run, () => session.publishRecord(
    'floor-witness', intendedWitnessBytes, { bytes: witness.bytes, facts: witness.facts })), intendedWitnessBytes, owner);
  const nextBytes = encode(next);
  const nextFacts = checkPublished(run, call(run, () => session.publishRecord(
    'floor', nextBytes, { bytes: floor.bytes, facts: floor.facts })), nextBytes, owner);
  const stableBytes = encode(stableWitness);
  const stableFacts = checkPublished(run, call(run, () => session.publishRecord(
    'floor-witness', stableBytes, { bytes: intendedWitnessBytes, facts: intendedWitnessFacts })), stableBytes, owner);
  const state = buildServiceFloorHistoryState({
    scope: SCOPE, platform: 'linux', architecture: 'x64', rootBindingFingerprint: previous.rootBindingFingerprint,
    registrationFingerprint: previous.registrationFingerprint, revision, action, component, serviceKey,
    transactionId: transaction.transactionId, transactionNonce: transaction.transactionNonce,
    transactionFingerprint: transaction.transactionFingerprint,
    historyEntryIdentity: clone(directory.identity), historyEntryIdentityFingerprint,
    previousHistoryStateFingerprint: previous.stateFingerprint, intentFingerprint: intent.intentFingerprint,
    floorFingerprint: next.floorFingerprint, witnessFingerprint: stableWitness.witnessFingerprint,
    floorRecordSha256: canonicalJsonHash(next, LIMITS), witnessRecordSha256: canonicalJsonHash(stableWitness, LIMITS),
    floorFileFacts: clone(nextFacts), witnessFileFacts: clone(stableFacts),
  });
  const stateBytes = encode(state);
  const stateFacts = checkPublished(run, call(run, () => session.publishFloorHistory(name, 'state.json', stateBytes)),
    stateBytes, owner);

  // Everything below reads the physical state back; nothing is taken from memory.
  const actions = [...entries.map((entry) => entry.action), action];
  const after = load(run, session, actions);
  // The facts pin the bytes (sha256 and size are verified on every read). The new state's
  // bytes carry the floor and witness facts written above, and load() ties them to the live
  // files, so only the two history files need their own comparison.
  const written = after.entries.at(-1);
  check(same(written.intent.facts, intentFacts) && same(written.state.facts, stateFacts));
  return after;
}

function guarded(operation) {
  const state = { writes: 0, ambiguous: false };
  try {
    return operation(state);
  } catch {
    throw refusal(state);
  }
}

const RESERVE_ACTIONS = Object.freeze([null, 'reserve', 'commit']);
const COMMIT_ACTIONS = Object.freeze([null, 'reserve', 'commit', 'reserve']);

export function reserveLinuxSuccessorFloor(input) {
  return guarded((state) => {
    check(exactData(input, ['session', 'transaction', 'candidate']));
    const session = checkSession(input.session);
    const transaction = checkTransaction(input.transaction);
    const { candidate } = input;
    check(exactData(candidate, ['applicationManifestFingerprint', 'releaseSequence']) &&
      isHex64(candidate.applicationManifestFingerprint) && candidate.releaseSequence === TARGET_SEQUENCE);

    const current = load(state, session, RESERVE_ACTIONS);
    const floor = current.floor.value;
    check(floor.committedSequence === COMMITTED_SEQUENCE && floor.highestReservedSequence === COMMITTED_SEQUENCE &&
      floor.committedManifestFingerprint !== candidate.applicationManifestFingerprint);
    const { component, serviceKey } = current.entries.at(-1).intent.value;
    const after = transition(state, session, current, 'reserve', transaction, {
      highestReservedSequence: TARGET_SEQUENCE,
      highestReservedManifestFingerprint: candidate.applicationManifestFingerprint,
      committedSequence: floor.committedSequence,
      committedManifestFingerprint: floor.committedManifestFingerprint,
      committedPublicationFingerprint: floor.committedPublicationFingerprint,
      committedTransactionId: floor.committedTransactionId,
      committedTransactionNonce: floor.committedTransactionNonce,
      committedTransactionFingerprint: floor.committedTransactionFingerprint,
      activeReservation: {
        component, serviceKey, transactionId: transaction.transactionId,
        transactionNonce: transaction.transactionNonce, transactionFingerprint: transaction.transactionFingerprint,
        sequence: TARGET_SEQUENCE, manifestFingerprint: candidate.applicationManifestFingerprint,
      },
    });
    return Object.freeze({
      floorFingerprint: after.floor.value.floorFingerprint,
      previousFloorFingerprint: floor.floorFingerprint,
      revision: after.floor.value.revision,
      writes: state.writes,
    });
  });
}

export function commitLinuxSuccessorFloor(input) {
  return guarded((state) => {
    check(exactData(input, ['session', 'transaction', 'publication']));
    const session = checkSession(input.session);
    const transaction = checkTransaction(input.transaction);
    const { publication } = input;
    check(exactData(publication, ['bindingFingerprint', 'manifestFingerprint']) &&
      isHex64(publication.bindingFingerprint) && isHex64(publication.manifestFingerprint));

    const current = load(state, session, COMMIT_ACTIONS);
    const floor = current.floor.value;
    const active = floor.activeReservation;
    const reserved = current.entries.at(-1).state.value;
    check(floor.committedSequence === COMMITTED_SEQUENCE && active?.sequence === TARGET_SEQUENCE && active.manifestFingerprint === publication.manifestFingerprint &&
      active.transactionId === transaction.transactionId && active.transactionNonce === transaction.transactionNonce &&
      transaction.transactionFingerprint !== reserved.transactionFingerprint);
    const after = transition(state, session, current, 'commit', transaction, {
      highestReservedSequence: floor.highestReservedSequence,
      highestReservedManifestFingerprint: floor.highestReservedManifestFingerprint,
      committedSequence: active.sequence,
      committedManifestFingerprint: active.manifestFingerprint,
      committedPublicationFingerprint: publication.bindingFingerprint,
      committedTransactionId: transaction.transactionId,
      committedTransactionNonce: transaction.transactionNonce,
      committedTransactionFingerprint: transaction.transactionFingerprint,
      activeReservation: null,
    });
    return Object.freeze({
      floorFingerprint: after.floor.value.floorFingerprint,
      revision: after.floor.value.revision,
      writes: state.writes,
    });
  });
}
