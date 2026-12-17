// Rebuild internally consistent records only on the disposable replay copy.
// Leave file identities and byte counts unchanged, including the live pair.
import fs from 'node:fs';
import assert from 'node:assert/strict';
import { canonicalJsonBytes, canonicalJsonHash } from '@gjc-remote/shared/strict-json';
import {
  buildServiceTransaction, buildServiceJournalHead, buildServiceArtifactBinding,
  buildServiceReferenceSlot, buildServiceReferenceRecord, buildServiceSequenceFloor,
  buildServiceFloorWitness, buildServiceFloorHistoryIntent, buildServiceFloorHistoryState,
} from '@gjc-remote/shared/service-lifecycle-envelope';

export async function spliceReservation(control, key, observer, fault, status) {
  assert(['wrong-phase-reservation', 'commit-high-water'].includes(fault));
  const commitOnly = fault === 'commit-high-water';
  assert.match(control, /^\/tmp\/issue240-v3\.dOLVdnYf\/run-[a-zA-Z0-9]+\/rootfs\/var\/lib\/gjc-remote\/service-control$/);
  const history = `${control}/floor/history`;
  const journal = `${control}/transaction/${key}`;
  const records = new Map();
  function read(path) {
    assert.equal(fs.realpathSync.native(path), path);
    const st = fs.lstatSync(path);
    assert(st.isFile() && st.nlink === 1 && st.uid === 1000);
    const bytes = fs.readFileSync(path);
    records.set(path, { bytes });
    return JSON.parse(bytes);
  }
  function replace(path, value) {
    const record = records.get(path);
    record.altered = canonicalJsonBytes(value);
    assert.equal(record.altered.length, record.bytes.length, path);
    return value;
  }
  const paths = fs.readdirSync(journal).filter(name => /^entry-/.test(name)).sort().map(name => `${journal}/${name}`);
  const entries = paths.map(read);
  const wrong = entries[1].transactionFingerprint;
  const dir = action => `${history}/${fs.readdirSync(history).find(name => name.includes(`-${action}-`))}`;
  const reserve = dir('reserve');
  const badName = reserve.replace(entries[0].transactionFingerprint, wrong);
  assert.notEqual(reserve, badName);
  assert(!fs.existsSync(badName));
  function transition(path, predecessor, publication) {
    const intentPath = `${path}/intent.json`;
    const statePath = `${path}/state.json`;
    const intent = read(intentPath);
    const state = read(statePath);
    if (commitOnly) {
      assert.equal(intent.action, 'commit');
      assert.equal(intent.intendedFloor.highestReservedSequence, 15);
      intent.intendedFloor.highestReservedSequence++;
    } else if (!predecessor) {
      intent.transactionFingerprint = wrong;
      intent.intendedWitness.transactionFingerprint = wrong;
      intent.intendedFloor.activeReservation.transactionFingerprint = wrong;
      state.transactionFingerprint = wrong;
    } else {
      const prior = predecessor.state;
      for (const record of [intent, intent.intendedWitness, intent.stableWitness, intent.intendedFloor, state]) {
        record.previousHistoryStateFingerprint = prior.stateFingerprint;
      }
      Object.assign(intent, { previousFloorFingerprint: prior.floorFingerprint, previousWitnessFingerprint: prior.witnessFingerprint,
        previousFloorRecordSha256: prior.floorRecordSha256, previousWitnessRecordSha256: prior.witnessRecordSha256,
        previousFloorFileFacts: prior.floorFileFacts, previousWitnessFileFacts: prior.witnessFileFacts });
      intent.intendedFloor.committedPublicationFingerprint = publication;
    }
    const floor = intent.intendedFloor = buildServiceSequenceFloor(intent.intendedFloor);
    intent.intendedWitness = buildServiceFloorWitness({ ...intent.intendedWitness,
      currentFloorFingerprint: intent.previousFloorFingerprint, intendedFloorFingerprint: floor.floorFingerprint });
    const witness = intent.stableWitness = buildServiceFloorWitness({ ...intent.stableWitness, currentFloorFingerprint: floor.floorFingerprint });
    state.intentFingerprint = replace(intentPath, buildServiceFloorHistoryIntent(intent)).intentFingerprint;
    state.floorFingerprint = floor.floorFingerprint;
    state.witnessFingerprint = witness.witnessFingerprint;
    state.floorRecordSha256 = state.floorFileFacts.sha256 = canonicalJsonHash(floor);
    state.witnessRecordSha256 = state.witnessFileFacts.sha256 = canonicalJsonHash(witness);
    return { floor, witness, state: replace(statePath, buildServiceFloorHistoryState(state)) };
  }
  function rebuildChain() {
    const reserved = transition(reserve);
    for (let index = 2; index < entries.length; index++) {
      const tx = entries[index];
      if (tx.publicationEvidence) tx.publicationEvidence.floorFingerprint = reserved.floor.floorFingerprint;
      entries[index] = replace(paths[index], buildServiceTransaction({ ...tx,
        previousJournalFingerprint: entries[index - 1].transactionFingerprint }));
    }
    const head = `${journal}/head.json`;
    const { transactionFingerprint, previousJournalFingerprint } = entries.at(-1);
    replace(head, buildServiceJournalHead({ ...read(head), transactionFingerprint, previousJournalFingerprint }));
    const refs = `${control}/reference/${key}.json`;
    const reference = read(refs);
    const files = reference.current.artifacts;
    files[0] = buildServiceArtifactBinding({ ...files[0], settlementFingerprint: entries[3].transactionFingerprint }, 'linux');
    reference.current = buildServiceReferenceSlot(reference.current, reference);
    replace(refs, buildServiceReferenceRecord(reference));
    return transition(dir('commit'), reserved, files[0].bindingFingerprint);
  }
  const committed = commitOnly ? transition(dir('commit')) : rebuildChain();
  for (const [suffix, value] of [['', committed.floor], ['.witness', committed.witness]]) {
    const file = `${control}/floor/application-linux-x64${suffix}.json`;
    read(file);
    replace(file, value);
  }
  const changes = [...records].filter(([, record]) => record.altered);
  function write(path, bytes) {
    const fd = fs.openSync(path, fs.constants.O_WRONLY | fs.constants.O_NOFOLLOW);
    try { assert.equal(fs.writeSync(fd, bytes), bytes.length); fs.fsyncSync(fd); }
    finally { fs.closeSync(fd); }
  }
  try {
    for (const [path, record] of changes) write(path, record.altered);
    if (commitOnly) {
      assert.equal(changes.length, 4);
      await status();
      return;
    }
    fs.renameSync(reserve, badName);
    const original = reserve.split('/').at(-1), renamed = badName.split('/').at(-1);
    try {
      assert(observer.observeReservation(original, renamed));
      await status();
    } finally {
      fs.renameSync(badName, reserve);
      assert(observer.observeReservation(renamed, original));
    }
  } finally {
    for (const [path, record] of changes) write(path, record.bytes);
  }
}
