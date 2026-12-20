// Guest-runnable: the floor module only talks to a session object, so every test
// here drives it against an in-memory fake of the CONTROL session members it
// calls (readFloorBindings, readRecord, listFloorHistory, listFloorHistoryFiles,
// readFloorHistory, createFloorHistory, publishRecord, publishFloorHistory). Nothing here needs root, systemd,
// /opt/gjc-remote or /var/lib/gjc-remote, and the native lock controller itself
// is not exercised: that is the session's job and is not verified by this file.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { canonicalJsonBytes, canonicalJsonHash } from '@gjc-remote/shared/strict-json';
import {
  buildServiceCandidateProof,
  buildServiceFinalProof,
  buildServiceFloorHistoryIntent,
  buildServiceFloorHistoryState,
  buildServiceFloorWitness,
  buildServiceJournalHead,
  buildServiceOldProof,
  buildServicePlatformState,
  buildServiceSequenceFloor,
  buildServiceTransaction,
  buildServiceTransitionProof,
  serviceNativeIdentityFingerprint,
} from '@gjc-remote/shared/service-lifecycle-envelope';
import { commitLinuxSuccessorFloor, reserveLinuxSuccessorFloor } from '../src/service-linux-successor-floor.js';

const sha = (value) => createHash('sha256').update(value).digest('hex');
const bytesOf = (value) => canonicalJsonBytes(value);
const jsonHash = (value) => canonicalJsonHash(value);
const SEC = '1'.repeat(64);
const SCOPE = 'application:linux:x64';
const COMMITTED_SEQUENCE = 15;
const KEY = 'gjc-first-install-daemon-16ea138cc41a90c78d3a0fbea270c0df7b512cbdfcb441879ec7cca455022134';
const ROOT = sha('root binding');
const REGISTRATION = sha('registration');
const MANIFEST_A = sha('manifest A');
const MANIFEST_B = sha('manifest B');
const BINDING_A = sha('binding A');
const BINDING_B = sha('binding B');
function g1JournalTransactions({ transactionId = 'tx-first', transactionNonce = '1'.repeat(32),
  releaseSequence = COMMITTED_SEQUENCE, manifestFingerprint = MANIFEST_A, extraActivation = false } = {}) {
  const old = buildServiceOldProof({ disposition: 'absent', manifestFingerprint: null, resourceProof: null,
    applicationManifestFingerprint: null, shawlManifestFingerprint: null, serviceGeneration: 0,
    activation: 'disabled-not-startable' }, 'linux');
  const candidate = buildServiceCandidateProof({ disposition: 'release', applicationManifestFingerprint: manifestFingerprint,
    shawlManifestFingerprint: null, releaseSequence, releaseTreeFingerprint: sha('G1 release tree'),
    compatibilityFingerprint: sha('G1 compatibility') }, 'linux');
  const transition = buildServiceTransitionProof({ oldFingerprint: old.oldFingerprint,
    candidateFingerprint: candidate.candidateFingerprint, expectedBeforeResourceFingerprint: null,
    expectedAfterResourceFingerprint: sha('G1 after resource'), platformResourceFingerprint: sha('G1 platform resource'),
    platformState: buildServicePlatformState('linux', 'trial') }, 'linux');
  const final = buildServiceFinalProof({ disposition: 'stable', manifestFingerprint: sha('G1 final manifest'),
    resourceProof: sha('G1 final resource'), applicationManifestFingerprint: manifestFingerprint,
    shawlManifestFingerprint: null, serviceGeneration: 1, activation: 'enabled' }, 'linux');
  const identity = (profile, inode, mode, owner = 'uid:0') => ({ profile, kind: 'linux-service-object-v1',
    device: '1', inode: String(inode), mode, owner, securitySha256: SEC });
  const publicationEvidence = {
    scratchIdentity: identity('service-staging-directory', 201, 0o040700),
    sourceIdentity: identity('service-release-directory', 202, 0o40550),
    destinationRootIdentity: identity('service-release-directory', 203, 0o40750),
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
const [G1_PREPARED, G1_SEQUENCE_RESERVED] = g1JournalTransactions();
const G1_RESERVE = { transactionId: G1_PREPARED.transactionId, transactionNonce: G1_PREPARED.transactionNonce,
  transactionFingerprint: G1_PREPARED.transactionFingerprint };
const G1_COMMIT = { transactionId: G1_SEQUENCE_RESERVED.transactionId, transactionNonce: G1_SEQUENCE_RESERVED.transactionNonce,
  transactionFingerprint: G1_SEQUENCE_RESERVED.transactionFingerprint };
const UPDATE_RESERVE = { transactionId: 'tx-update', transactionNonce: '2'.repeat(32), transactionFingerprint: sha('update prepared') };
const UPDATE_COMMIT = { ...UPDATE_RESERVE, transactionFingerprint: sha('update commit-floor intent') };
const CANDIDATE = { applicationManifestFingerprint: MANIFEST_B, releaseSequence: 16 };
const PUBLICATION = { bindingFingerprint: BINDING_B, manifestFingerprint: MANIFEST_B };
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
  const world = { files: new Map(), dirs: new Map(), log: [], mutations: 0, fault: null, lie: null, beforeMutation: null,
    head: null, bindings: { rootBindingFingerprint: ROOT, registrationFingerprint: REGISTRATION } };
  world.facts = (bytes, owner = 'uid:1000') => ({ kind: 'linux-file-v1', device: '1', inode: String(counter++),
    size: bytes.length, sha256: sha(bytes), mode: 0o100660, owner, securitySha256: SEC });
  world.identity = () => ({ profile: 'service-control-directory', kind: 'linux-service-object-v1', device: '1',
    inode: String(counter++), mode: 0o40770, owner: 'uid:1000', securitySha256: SEC });
  world.put = (name, bytes) => { const entry = { bytes: Buffer.from(bytes), facts: world.facts(bytes) }; world.files.set(name, entry); return entry; };
  world.putFile = (dir, file, bytes) => { const entry = { bytes: Buffer.from(bytes), facts: world.facts(bytes) }; dir.files.set(file, entry); return entry; };
  world.addDirectory = (name) => { const dir = { identity: world.identity(), files: new Map() }; world.dirs.set(name, dir); return dir; };
  world.setJournal = (transactions) => {
    const entries = transactions.map((value, index) => {
      const bytes = bytesOf(value);
      return { sequence: index + 1, bytes, facts: world.facts(bytes) };
    });
    const latest = transactions.at(-1);
    const head = buildServiceJournalHead({ serviceKey: latest.serviceKey, component: latest.component,
      platform: latest.platform, architecture: latest.architecture, sequence: entries.length,
      serviceGeneration: latest.serviceGeneration, transactionId: latest.transactionId,
      transactionNonce: latest.transactionNonce, transactionFingerprint: latest.transactionFingerprint,
      previousJournalFingerprint: latest.previousJournalFingerprint });
    const bytes = bytesOf(head);
    world.journal = { head: { bytes, facts: world.facts(bytes) }, entries, pending: null };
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
      const entry = world.files.get(name);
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

// A first install as the stock store leaves it: r0 bootstrap, r1 reserve, r2 commit.
function installed({ sequence = 15, journal = g1JournalTransactions() } = {}) {
  const world = makeWorld();
  world.bootstrap();
  world.install('reserve', G1_RESERVE, (head) => reserveFields(head, G1_RESERVE, sequence, MANIFEST_A));
  world.install('commit', G1_COMMIT, (head) => commitFields(head, G1_COMMIT, BINDING_A));
  world.setJournal(journal);
  return world;
}

function reserved(overrides = {}) {
  const world = installed();
  world.install('reserve', UPDATE_RESERVE, (head) => reserveFields(head, UPDATE_RESERVE, 16, MANIFEST_B));
  Object.assign(world, overrides);
  return world;
}

const reserveInput = (world, extra = {}) => ({ session: world.session, transaction: UPDATE_RESERVE, candidate: CANDIDATE, ...extra });
const commitInput = (world, extra = {}) => ({ session: world.session, transaction: UPDATE_COMMIT, publication: PUBLICATION, ...extra });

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
  assert.deepEqual(floor.activeReservation, { component: 'daemon', serviceKey: KEY, transactionId: 'tx-update',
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
  assert.equal(floor.committedTransactionId, 'tx-update');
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
  for (const transaction of [{ ...UPDATE_RESERVE, transactionNonce: disguise('2'.repeat(32)) }, { ...UPDATE_RESERVE, transactionId: disguise('tx-update') }]) {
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
  const world = makeWorld();
  world.bootstrap();
  world.install('reserve', G1_RESERVE, (head) => reserveFields(head, G1_RESERVE, reserveSequence, MANIFEST_A));
  world.install('commit', G1_COMMIT, (head) => ({ ...commitFields(head, G1_COMMIT, BINDING_A), ...commitPatch }));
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
    const world = installed();
    world.setJournal(journal);
    world.reset();
    assertNoWrites(world, () => reserveLinuxSuccessorFloor(reserveInput(world)));
  }
});

test('accepts both complete G1 journal lengths and uses their initial prepared/reserved entries', () => {
  for (const extraActivation of [false, true]) {
    const journal = g1JournalTransactions({ extraActivation });
    assert.equal(journal.length, extraActivation ? 38 : 35);
    const world = installed({ journal });
    world.reset();
    assert.doesNotThrow(() => reserveLinuxSuccessorFloor(reserveInput(world)));
    assert.equal(world.mutations, 6);
  }
});

test('rejects an abbreviated G1 journal and identity changes anywhere in its full prefix', () => {
  const abbreviated = installed({ journal: [G1_PREPARED, G1_SEQUENCE_RESERVED] });
  abbreviated.reset();
  assertNoWrites(abbreviated, () => reserveLinuxSuccessorFloor(reserveInput(abbreviated)));

  const changedIdentity = g1JournalTransactions();
  changedIdentity[10] = buildServiceTransaction({ ...changedIdentity[10], transactionId: 'tx-foreign',
    transactionNonce: '3'.repeat(32), previousJournalFingerprint: changedIdentity[9].transactionFingerprint });
  for (let index = 11; index < changedIdentity.length; index += 1) {
    changedIdentity[index] = buildServiceTransaction({ ...changedIdentity[index],
      previousJournalFingerprint: changedIdentity[index - 1].transactionFingerprint });
  }
  const changed = installed({ journal: changedIdentity });
  changed.reset();
  assertNoWrites(changed, () => reserveLinuxSuccessorFloor(reserveInput(changed)));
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
