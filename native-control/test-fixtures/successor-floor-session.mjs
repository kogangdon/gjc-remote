import { canonicalJsonBytes, parseCanonicalJsonBytes } from '../../shared/strict-json.js';
import { openLinuxSuccessorSession } from '../src/service-linux-successor-session.js';
import { createSuccessorStoreNative, SUCCESSOR_FAKE_KEY } from './successor-store-native.mjs';

const bytesOf = (value) => canonicalJsonBytes(value, { maxDepth: 64, maxNodes: 2_000_000 });
const entryName = (sequence) => `entry-${String(sequence).padStart(16, '0')}.json`;

export function createSuccessorFloorSession(snapshot, { openSession = openLinuxSuccessorSession } = {}) {
  const registration = snapshot.records.registration.value;
  const nativeStore = createSuccessorStoreNative({ registration, registrationFacts: snapshot.records.registration.facts });
  const openInput = nativeStore.openInput();
  const serviceKey = snapshot.records.manifest.value.serviceKey;
  if (serviceKey !== SUCCESSOR_FAKE_KEY) throw new Error('successor fixture service key');

  for (const entry of snapshot.history.entries) {
    const name = entry.path.slice(entry.path.lastIndexOf('/') + 1);
    const path = ['floor', 'history', name];
    nativeStore.makeDirectory(path, entry.identity);
    if (entry.intent !== undefined) nativeStore.seedFile([...path, 'intent.json'], bytesOf(entry.intent.value), entry.intent.facts);
    nativeStore.seedFile([...path, 'state.json'], bytesOf(entry.state.value), entry.state.facts);
  }
  nativeStore.seedFile(['floor', 'application-linux-x64.json'], bytesOf(snapshot.records.applicationFloor.value),
    snapshot.records.applicationFloor.facts);
  nativeStore.seedFile(['floor', 'application-linux-x64.witness.json'], bytesOf(snapshot.records.applicationWitness.value),
    snapshot.records.applicationWitness.facts);
  nativeStore.seedFile(['manifest', serviceKey, 'current.json'], bytesOf(snapshot.records.manifest.value), snapshot.records.manifest.facts);
  nativeStore.seedFile(['manifest', serviceKey, 'current-resource.json'], bytesOf(snapshot.records.resource.value), snapshot.records.resource.facts);
  nativeStore.seedFile(['reference', `${serviceKey}.json`], bytesOf(snapshot.records.references.value), snapshot.records.references.facts);

  for (const [index, entry] of snapshot.journalEntries.entries()) {
    nativeStore.seedFile(['transaction', serviceKey, entryName(index + 1)], bytesOf(entry.value), entry.facts);
  }
  nativeStore.seedFile(['transaction', serviceKey, 'head.json'], bytesOf(snapshot.records.journalHead.value), snapshot.records.journalHead.facts);

  const session = openSession({ native: nativeStore.native, ...openInput });
  function seedJournal(documentBytes) {
    const document = parseCanonicalJsonBytes(documentBytes, { maxDepth: 64, maxNodes: 2_000_000 });
    for (const [index, entry] of document.entries.entries()) {
      nativeStore.seedFile(['transaction', serviceKey, entryName(snapshot.journalEntries.length + index + 1)], bytesOf(entry));
    }
    nativeStore.seedFile(['transaction', serviceKey, 'head.json'], bytesOf(document.head));
  }
  return Object.freeze({ nativeStore, session, seedJournal });
}
