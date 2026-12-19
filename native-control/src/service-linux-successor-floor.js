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
const HISTORY_NAME = /^application-linux-x64-r([0-9]{16})-(?:(bootstrap)|(reserve|commit|abandon)-([0-9a-f]{64})-(.+))$/;
const SESSION_METHODS = ['readRecord', 'listFloorHistory', 'readFloorHistory', 'createFloorHistory',
  'publishRecord', 'publishFloorHistory'];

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

// undefined: not a floor history name (ignored, as the stock store does);
// null: has the floor history prefix but is malformed (refused).
function parseHistoryName(name) {
  if (!name.startsWith(`${PREFIX}-r`)) return undefined;
  const match = HISTORY_NAME.exec(name);
  if (match === null) return null;
  const revision = Number(match[1]);
  if (match[2] !== undefined) {
    return revision === 0 ? { revision, action: null, transactionFingerprint: null, serviceKey: null } : null;
  }
  if (revision === 0) return null;
  try { validateServiceKey(match[5]); } catch { return null; }
  return { revision, action: match[3], transactionFingerprint: match[4], serviceKey: match[5] };
}

function readFile(run, session, name, file) {
  const result = call(run, () => session.readFloorHistory(name, file));
  check(typeof result.present === 'boolean');
  return result.present ? checkRead(result) : null;
}

function checkRead(result) {
  const { bytes, facts } = result;
  check(Buffer.isBuffer(bytes));
  validateServiceNativeFileFacts(facts, 'linux');
  check(facts.size === bytes.length && facts.sha256 === sha256(bytes));
  return { bytes, facts };
}

function parseRead(read, validator) {
  const value = parseCanonicalJsonBytes(read.bytes, LIMITS);
  validator(value);
  return { value, bytes: read.bytes, facts: read.facts };
}

function readRecord(run, session, name, validator) {
  const result = call(run, () => session.readRecord(name));
  return parseRead(checkRead(result), validator);
}

function readHistoryFile(run, session, name, file, validator) {
  const read = readFile(run, session, name, file);
  return read === null ? null : parseRead(read, validator);
}

function listHistory(run, session) {
  const listing = call(run, () => session.listFloorHistory());
  const entries = [];
  for (const item of listing) {
    check(exactData(item, ['name', 'identity']));
    const descriptor = parseHistoryName(item.name);
    if (descriptor === undefined) continue;
    check(descriptor !== null);
    validateServiceNativeIdentity(item.identity, 'linux', 'service-control-directory');
    entries.push({ name: item.name, identity: item.identity, ...descriptor });
  }
  entries.sort((left, right) => left.revision - right.revision);
  entries.forEach((entry, index) => check(entry.revision === index));
  return entries;
}

// Mirrors the history relations of the stock store's #readFloorHistory and of
// the offline checkHistory in scripts/linux-first-install-snapshot.mjs.
function checkEntries(entries, floor, witness) {
  const first = entries[0].state.value;
  const owner = entries[0].identity.owner;
  const live = new Set();
  const distinct = ({ device, inode }) => {
    const key = `${device}:${inode}`;
    check(!live.has(key));
    live.add(key);
  };
  let previous = null;
  let component = null;
  let serviceKey = null;
  for (const entry of entries) {
    const { revision, identity } = entry;
    const state = entry.state.value;
    const intent = entry.intent?.value ?? null;
    const identityFingerprint = serviceNativeIdentityFingerprint(identity, 'linux', 'service-control-directory');
    check(identity.owner === owner && identity.mode === 0o40770);
    distinct(identity);
    distinct(entry.state.facts);
    check(entry.state.facts.owner === owner);
    check((revision === 0) === (intent === null));
    const context = {
      scope: SCOPE, platform: 'linux', architecture: 'x64',
      rootBindingFingerprint: first.rootBindingFingerprint, registrationFingerprint: first.registrationFingerprint,
      revision, action: entry.action, previousHistoryStateFingerprint: previous?.stateFingerprint ?? null,
      serviceKey: entry.serviceKey, transactionFingerprint: entry.transactionFingerprint,
      historyEntryIdentityFingerprint: identityFingerprint,
    };
    const checkContext = (record) => {
      for (const [key, value] of Object.entries(context)) check(record[key] === value);
      check(same(record.historyEntryIdentity, identity));
    };
    checkContext(state);
    let intendedFloor;
    let stableWitness;
    if (revision === 0) {
      check(state.component === null && state.transactionId === null && state.transactionNonce === null);
      const base = { scope: SCOPE, revision: 0, historyEntryIdentityFingerprint: identityFingerprint,
        previousHistoryStateFingerprint: null };
      intendedFloor = buildServiceSequenceFloor({
        ...base, highestReservedSequence: 0, highestReservedManifestFingerprint: null,
        committedSequence: 0, committedManifestFingerprint: null, committedPublicationFingerprint: null,
        committedTransactionId: null, committedTransactionNonce: null, committedTransactionFingerprint: null,
        activeReservation: null,
      });
      stableWitness = buildServiceFloorWitness({
        ...base, platform: 'linux', architecture: 'x64', rootBindingFingerprint: state.rootBindingFingerprint,
        state: 'stable', action: null, component: null, serviceKey: null,
        currentFloorFingerprint: intendedFloor.floorFingerprint, intendedFloorFingerprint: null,
        transactionId: null, transactionNonce: null, transactionFingerprint: null,
      });
      check(state.floorRecordSha256 === canonicalJsonHash(intendedFloor, LIMITS) &&
        state.witnessRecordSha256 === canonicalJsonHash(stableWitness, LIMITS));
    } else {
      component ??= state.component;
      serviceKey ??= state.serviceKey;
      check(state.component === component && state.serviceKey === serviceKey);
      for (const key of ['component', 'transactionId', 'transactionNonce']) check(state[key] === intent[key]);
      checkContext(intent);
      distinct(entry.intent.facts);
      check(entry.intent.facts.owner === owner && intent.component === component);
      check(state.intentFingerprint === intent.intentFingerprint &&
        intent.previousFloorFingerprint === previous.floorFingerprint &&
        intent.previousWitnessFingerprint === previous.witnessFingerprint &&
        intent.previousFloorRecordSha256 === previous.floorRecordSha256 &&
        intent.previousWitnessRecordSha256 === previous.witnessRecordSha256 &&
        same(intent.previousFloorFileFacts, previous.floorFileFacts) &&
        same(intent.previousWitnessFileFacts, previous.witnessFileFacts));
      intendedFloor = intent.intendedFloor;
      stableWitness = intent.stableWitness;
      check(state.floorRecordSha256 === canonicalJsonHash(intendedFloor, LIMITS) &&
        state.witnessRecordSha256 === canonicalJsonHash(stableWitness, LIMITS));
    }
    check(state.floorFingerprint === intendedFloor.floorFingerprint &&
      state.witnessFingerprint === stableWitness.witnessFingerprint &&
      state.floorFileFacts.owner === owner && state.witnessFileFacts.owner === owner &&
      (state.floorFileFacts.device !== state.witnessFileFacts.device ||
        state.floorFileFacts.inode !== state.witnessFileFacts.inode));
    if (revision > 0) {
      const before = entries[revision - 1].intendedFloor;
      const kept = (keys) => keys.every((key) => before[key] === intendedFloor[key]);
      check(intendedFloor.revision === revision && intendedFloor.scope === SCOPE);
      if (entry.action === 'reserve') {
        const reservation = intendedFloor.activeReservation;
        check(before.activeReservation === null && reservation !== null &&
          reservation.sequence > before.highestReservedSequence &&
          intendedFloor.highestReservedSequence === reservation.sequence &&
          kept(['committedSequence', 'committedManifestFingerprint', 'committedPublicationFingerprint',
            'committedTransactionId', 'committedTransactionNonce', 'committedTransactionFingerprint']));
      } else {
        const reservation = before.activeReservation;
        check(entry.action === 'commit' && reservation !== null && intendedFloor.activeReservation === null &&
          intendedFloor.committedSequence === reservation.sequence &&
          intendedFloor.committedManifestFingerprint === reservation.manifestFingerprint &&
          intendedFloor.committedTransactionId === reservation.transactionId &&
          intendedFloor.committedTransactionNonce === reservation.transactionNonce &&
          intendedFloor.committedTransactionFingerprint === entry.transactionFingerprint &&
          kept(['highestReservedSequence', 'highestReservedManifestFingerprint']));
      }
    }
    entry.intendedFloor = intendedFloor;
    entry.stableWitness = stableWitness;
    previous = state;
  }
  // The live pair must be exactly what the newest revision recorded.
  const newest = entries.at(-1);
  check(same(floor.value, newest.intendedFloor) && same(witness.value, newest.stableWitness) &&
    same(floor.facts, newest.state.value.floorFileFacts) && same(witness.facts, newest.state.value.witnessFileFacts) &&
    floor.facts.owner === owner && witness.facts.owner === owner);
  distinct(floor.facts);
  distinct(witness.facts);
}

function load(run, session, count, actions) {
  const floor = readRecord(run, session, 'floor', validateServiceSequenceFloor);
  const witness = readRecord(run, session, 'floor-witness', validateServiceFloorWitness);
  const entries = listHistory(run, session);
  check(entries.length === count && entries.every((entry, index) => entry.action === actions[index]));
  for (const entry of entries) {
    entry.intent = readHistoryFile(run, session, entry.name, 'intent.json', validateServiceFloorHistoryIntent);
    entry.state = readHistoryFile(run, session, entry.name, 'state.json', validateServiceFloorHistoryState);
    check(entry.state !== null);
  }
  checkEntries(entries, floor, witness);
  check(floor.value.scope === SCOPE && floor.value.revision === count - 1);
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
  const { component, serviceKey } = entries.at(-1).state.value;
  const owner = entries[0].identity.owner;
  const name = historyName(revision, action, transaction.transactionFingerprint, serviceKey);

  const created = call(run, () => session.createFloorHistory(name));
  run.ambiguous = true;
  check(exactData(created, ['writes']));
  countWrites(run, created);
  const directory = listHistory(run, session).find((entry) => entry.name === name);
  check(directory !== undefined && directory.revision === revision && directory.identity.owner === owner &&
    directory.identity.mode === 0o40770 &&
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
  const after = load(run, session, revision + 1, actions);
  const written = after.entries.at(-1);
  check(after.floor.bytes.equals(nextBytes) && after.witness.bytes.equals(stableBytes) &&
    same(after.floor.facts, nextFacts) && same(after.witness.facts, stableFacts) &&
    written.name === name && same(written.identity, directory.identity) &&
    written.intent.bytes.equals(intentBytes) && same(written.intent.facts, intentFacts) &&
    written.state.bytes.equals(stateBytes) && same(written.state.facts, stateFacts));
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

    const current = load(state, session, 3, RESERVE_ACTIONS);
    const floor = current.floor.value;
    check(floor.revision === 2 && floor.committedSequence === COMMITTED_SEQUENCE && floor.activeReservation === null &&
      floor.highestReservedSequence === COMMITTED_SEQUENCE &&
      floor.committedManifestFingerprint !== candidate.applicationManifestFingerprint);
    const { component, serviceKey } = current.entries.at(-1).state.value;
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

    const current = load(state, session, 4, COMMIT_ACTIONS);
    const floor = current.floor.value;
    const active = floor.activeReservation;
    const reserved = current.entries.at(-1).state.value;
    check(floor.revision === 3 && floor.committedSequence === COMMITTED_SEQUENCE && active !== null &&
      active.sequence === TARGET_SEQUENCE && active.manifestFingerprint === publication.manifestFingerprint &&
      active.transactionId === transaction.transactionId && active.transactionNonce === transaction.transactionNonce &&
      active.transactionFingerprint === reserved.transactionFingerprint &&
      transaction.transactionFingerprint !== reserved.transactionFingerprint &&
      active.component === reserved.component && active.serviceKey === reserved.serviceKey);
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
