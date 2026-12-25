// Pure checks shared by the offline installation and successor evidence readers.
import { createHash } from 'node:crypto';
import { types } from 'node:util';
import { canonicalJsonBytes, canonicalJsonHash, utf8Compare } from '../shared/strict-json.js';
import {
  LINUX_PACKAGE_PROFILE as EVIDENCE_PROFILE, buildServiceSequenceFloor, buildServiceFloorWitness,
  validateServiceStoreRegistration, validateServiceStoreRegistrationIncarnation, validateServiceFloorWitness,
  validateServiceFloorHistoryIntent, validateServiceFloorHistoryState,
  validateServiceManifest, validateServiceResourceProof, validateServiceStartupProof,
  validateServiceReferenceRecord, validateServiceJournalHead, validateServiceTransaction, validateServiceSequenceFloor,
  validateLinuxPackageJournalPrefix,
  validateServiceNativeFileFacts, validateServiceNativeIdentity,
} from '../shared/service-lifecycle-envelope.js';

export const FIRST_INSTALL_FIXED = Object.freeze({
  guest: 'gjc-issue240-first-install', generationPath: '/opt/gjc-first-install/g003-first-install-v1',
  platform: 'linux', architecture: 'x64', version: '0.4.0-rc.15', sequence: 15,
  nodeVersion: '26.12.1',
  applicationFingerprint: '7fcce1e7e07fcd4e06ff2ba74c6cec3990d10431ea65692575f9bdfb4b499b2e',
  archiveSha256: '6c4fd377c178a2c474e2196fb6bfe827739dbbe0a383f336441e9678562bed7d',
  manifestName: 'gjc-remote-service-linux-x64.manifest.json',
  signatureName: 'gjc-remote-service-linux-x64.manifest.json.sig',
  archiveName: 'gjc-remote-service-0.4.0-rc.15-linux-x64.tar.gz',
});
const JSON_LIMITS = Object.freeze({ maxBytes: 64 * 1024 * 1024, maxDepth: 64, maxNodes: 2_000_000 });
const CONTROL = '/var/lib/gjc-remote/service-control';
const FLOOR = `${CONTROL}/floor`;
const HISTORY = `${FLOOR}/history`;
const HASH = /^[0-9a-f]{64}$/;
const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const jsonHash = (value) => canonicalJsonHash(value, JSON_LIMITS);
const same = (left, right) => jsonHash(left) === jsonHash(right);

function invalid() { throw new Error('FIRST_INSTALL_REPORT_EVIDENCE_INVALID'); }
function require(value) { if (!value) invalid(); }
function exact(value, keys) {
  require(value !== null && typeof value === 'object' && !types.isProxy(value) &&
    Object.getPrototypeOf(value) === Object.prototype && Reflect.ownKeys(value).length === keys.length &&
    keys.every((key) => { const d = Object.getOwnPropertyDescriptor(value, key); return d?.enumerable && Object.hasOwn(d, 'value'); }));
  return value;
}
function digest(value) { require(typeof value === 'string' && HASH.test(value)); return value; }
function tick(value) {
  require(typeof value === 'string' && /^(?:0|[1-9][0-9]{0,19})$/.test(value)); return BigInt(value);
}
function linuxPath(value) {
  require(typeof value === 'string' && value.startsWith('/') && value.length <= 4096 &&
    !/[\\\x00-\x20\x7f]/.test(value) && (value === '/' || value.slice(1).split('/').every((part) => part && part !== '.' && part !== '..')));
  return value;
}

// The first successful gate and the last check before enablement must be
// observations of one connection. A longer journal may only append rows.
export function validateInstallWitnessContinuity(value) {
  const trial = value.trial;
  const first = value.applicationWitness;
  const last = value.preEnableWitness;
  for (const [receipt, evidence] of [[first, value.journalEvidence], [last, value.preEnableJournalEvidence]]) {
    exact(evidence, ['manager', 'originalBoundary', 'journalRecords']);
    require(same(evidence.originalBoundary, { preStartCursor: trial.preStartCursor, boundaryMs: trial.boundaryMs, bootId: trial.bootId }) &&
      receipt.originalBoundaryFingerprint === jsonHash(evidence.originalBoundary));
    require(Array.isArray(evidence.journalRecords) && evidence.journalRecords.length >= 1 && evidence.journalRecords.length <= 256);
    const cursors = new Set();
    let previousTick = 0n;
    for (const event of evidence.journalRecords) {
      exact(event, ['cursor', 'unitName', 'bootId', 'invocationId', 'pid', 'realtimeMs', 'monotonicUsec']);
      const timestamp = tick(event.monotonicUsec);
      require(typeof event.cursor === 'string' && event.cursor.length >= 1 && event.cursor.length <= 2048 &&
        event.cursor !== trial.preStartCursor && !cursors.has(event.cursor) && event.unitName === trial.unitName &&
        event.bootId === trial.bootId && event.invocationId === trial.invocationId && event.pid === trial.mainPid &&
        Number.isSafeInteger(event.realtimeMs) && event.realtimeMs >= trial.boundaryMs &&
        timestamp >= previousTick && timestamp * 1000n <= tick(receipt.observedAtNs));
      cursors.add(event.cursor);
      previousTick = timestamp;
    }
  }
  for (const key of ['operationId', 'daemon', 'peer', 'clientSocket', 'peerSocket', 'events',
    'socketGeneration', 'expiresAtNs', 'releaseFingerprint', 'configurationFingerprint']) {
    require(same(first[key], last[key]));
  }
  require(first.socketGeneration === 1 && tick(first.observedAtNs) <= tick(last.observedAtNs));
  const keys = ['registeredAtNs', 'registerOkAtNs', 'pingAtNs', 'pongAtNs'];
  const events = exact(first.events, keys);
  let previous = 0n;
  for (const key of keys) {
    const at = tick(events[key]);
    require(at > previous);
    previous = at;
  }
  require(previous <= tick(first.observedAtNs) && tick(last.observedAtNs) <= tick(first.expiresAtNs) &&
    tick(first.expiresAtNs) - tick(events.registeredAtNs) <= 60_000_000_000n);
  const original = value.journalEvidence.journalRecords;
  const final = value.preEnableJournalEvidence.journalRecords;
  require(final.length >= original.length &&
    original.every((row, index) => same(row, final[index])));
}

function scope(value, subject) {
  require(value.component === 'daemon' && value.platform === 'linux' && value.architecture === 'x64' &&
    value.serviceKey === subject.serviceKey && value.serviceGeneration === 1);
}
function actor(value, uid, code) {
  exact(value, ['uid', 'codeSha256', 'capabilities', 'tracing']);
  require(value.uid === uid && value.codeSha256 === code && value.capabilities === 'none' && value.tracing === false);
}
function paths(key) {
  return { manifest: `${CONTROL}/manifest/${key}/current.json`, resource: `${CONTROL}/manifest/${key}/current-resource.json`,
    startup: `${CONTROL}/manifest/${key}/startup.json`, references: `${CONTROL}/reference/${key}.json`,
    journalHead: `${CONTROL}/transaction/${key}/head.json`, applicationFloor: `${FLOOR}/application-linux-x64.json`,
    applicationWitness: `${FLOOR}/application-linux-x64.witness.json`, registration: `${FLOOR}/store-registration.json`,
    incarnation: `${HISTORY}/registration-incarnation.json` };
}
function checkControlFile(facts, value, management) {
  validateServiceNativeFileFacts(facts, 'linux');
  const bytes = canonicalJsonBytes(value, JSON_LIMITS);
  require(facts.owner === management && facts.mode === 0o100660 && facts.size === bytes.length && facts.sha256 === hash(bytes));
}
function record(value, path, validator, management) {
  exact(value, ['path', 'facts', 'value']); require(value.path === path); validator(value.value);
  checkControlFile(value.facts, value.value, management);
  return value.value;
}
// Native ServiceStoreRolesFingerprint is length-framed, not the shared JSON roles fingerprint.
function nativeRolesFingerprint(roles) {
  const digest = createHash('sha256');
  const length = Buffer.alloc(8);
  for (const field of ['gjc-remote/service-roles/v1', roles.management.value, roles.bot.value,
    roles.recovery.value, roles.daemon.value, roles.system.value]) {
    length.writeBigUInt64BE(BigInt(Buffer.byteLength(field)));
    digest.update(length).update(field);
  }
  return digest.digest('hex');
}
function checkHistory(snapshot, records, journal, management) {
  const { history, records: files } = snapshot;
  const { registration, incarnation, manifest, applicationFloor, applicationWitness } = records;
  const { rootBinding, registrationFingerprint } = registration;
  exact(history, ['path', 'identity', 'entries']);
  require(history.path === HISTORY && Array.isArray(history.entries) && history.entries.length === 3 &&
    registration.platform === 'linux' && registration.architecture === 'x64' &&
    registration.serviceRolesFingerprint === manifest.rolesFingerprint && same(registration.roles, manifest.roles) &&
    rootBinding.rootPath === CONTROL && rootBinding.rolesFingerprint === nativeRolesFingerprint(manifest.roles) &&
    same(rootBinding.identity, snapshot.controlRootIdentity) && same(registration.historyRootIdentity, history.identity) &&
    incarnation.platform === 'linux' && incarnation.architecture === 'x64' &&
    incarnation.rootBindingFingerprint === rootBinding.bindingFingerprint &&
    incarnation.historyRootIdentityFingerprint === registration.historyRootIdentityFingerprint &&
    incarnation.registrationFingerprint === registrationFingerprint &&
    incarnation.registrationRecordSha256 === files.registration.facts.sha256 &&
    same(incarnation.registrationFileFacts, files.registration.facts));

  // Only currently live paths must be disjoint. Replaced floor/witness inodes can be reused.
  const identities = new Set();
  function distinct({ device, inode }) {
    const key = `${device}:${inode}`;
    require(!identities.has(key)); identities.add(key);
  }
  for (const directory of [rootBinding.identity, ...Object.values(rootBinding.directoryIdentities), history.identity]) {
    require(directory.mode === 0o40770); distinct(directory);
  }
  for (const file of [...Object.values(files), ...snapshot.journalEntries]) distinct(file.facts);
  let previous, reservation;
  for (const [revision, action] of [null, 'reserve', 'commit'].entries()) {
    const entry = exact(history.entries[revision], action ? ['path', 'identity', 'state', 'intent'] : ['path', 'identity', 'state']);
    // Reserve uses prepared, commit uses sequence-reserved, not the later publication settlement.
    const tx = action === null ? null : journal[revision - 1];
    const suffix = action ? `${action}-${tx.transactionFingerprint}-${tx.serviceKey}` : 'bootstrap';
    require(entry.path === `${HISTORY}/application-linux-x64-r${String(revision).padStart(16, '0')}-${suffix}`);
    validateServiceNativeIdentity(entry.identity, 'linux', 'service-control-directory');
    require(entry.identity.owner === management && entry.identity.mode === 0o40770);
    distinct(entry.identity);
    const state = record(entry.state, `${entry.path}/state.json`, validateServiceFloorHistoryState, management);
    distinct(entry.state.facts);
    const context = { scope: applicationFloor.scope, platform: 'linux', architecture: 'x64',
      rootBindingFingerprint: rootBinding.bindingFingerprint, registrationFingerprint, revision, action,
      previousHistoryStateFingerprint: previous?.stateFingerprint ?? null,
      component: tx?.component ?? null, serviceKey: tx?.serviceKey ?? null, transactionId: tx?.transactionId ?? null,
      transactionNonce: tx?.transactionNonce ?? null, transactionFingerprint: tx?.transactionFingerprint ?? null };
    function checkContext(value) {
      for (const [key, expected] of Object.entries(context)) require(value[key] === expected);
      require(same(value.historyEntryIdentity, entry.identity));
    }
    checkContext(state);
    let floor, witness;
    if (action === null) {
      // Bootstrap has no intent. The store's zero floor and stable witness are
      // deterministic given the retained directory and registration, not file observations.
      const fields = { scope: state.scope, revision, historyEntryIdentityFingerprint: state.historyEntryIdentityFingerprint,
        previousHistoryStateFingerprint: null };
      floor = buildServiceSequenceFloor({ ...fields, highestReservedSequence: 0, highestReservedManifestFingerprint: null,
        committedSequence: 0, committedManifestFingerprint: null, committedPublicationFingerprint: null,
        committedTransactionId: null, committedTransactionNonce: null, committedTransactionFingerprint: null, activeReservation: null });
      witness = buildServiceFloorWitness({ ...fields, platform: 'linux', architecture: 'x64',
        rootBindingFingerprint: state.rootBindingFingerprint, state: 'stable', action: null, component: null, serviceKey: null,
        currentFloorFingerprint: floor.floorFingerprint, intendedFloorFingerprint: null,
        transactionId: null, transactionNonce: null, transactionFingerprint: null });
    } else {
      const intent = record(entry.intent, `${entry.path}/intent.json`, validateServiceFloorHistoryIntent, management);
      distinct(entry.intent.facts);
      checkContext(intent);
      require(state.intentFingerprint === intent.intentFingerprint &&
        intent.previousFloorFingerprint === previous.floorFingerprint && intent.previousWitnessFingerprint === previous.witnessFingerprint &&
        intent.previousFloorRecordSha256 === previous.floorRecordSha256 && intent.previousWitnessRecordSha256 === previous.witnessRecordSha256 &&
        same(intent.previousFloorFileFacts, previous.floorFileFacts) && same(intent.previousWitnessFileFacts, previous.witnessFileFacts));
      floor = intent.intendedFloor;
      witness = intent.stableWitness;
      if (action === 'reserve') {
        require(floor.committedSequence === 0 && floor.activeReservation.sequence === tx.candidate.releaseSequence &&
          floor.activeReservation.manifestFingerprint === tx.candidate.applicationManifestFingerprint &&
          floor.activeReservation.manifestFingerprint === FIRST_INSTALL_FIXED.applicationFingerprint);
        reservation = floor;
      } else {
        require(same(floor, applicationFloor) && same(witness, applicationWitness) &&
          same(state.floorFileFacts, files.applicationFloor.facts) && same(state.witnessFileFacts, files.applicationWitness.facts));
      }
    }
    require(state.floorFingerprint === floor.floorFingerprint && state.witnessFingerprint === witness.witnessFingerprint &&
      (state.floorFileFacts.device !== state.witnessFileFacts.device || state.floorFileFacts.inode !== state.witnessFileFacts.inode));
    // The shared state validator also equates both record digests to the corresponding facts.
    checkControlFile(state.floorFileFacts, floor, management);
    checkControlFile(state.witnessFileFacts, witness, management);
    previous = state;
  }
  return reservation;
}
function transactionIdentity(tx) {
  const { phase, substep, publicationEvidence, previousJournalFingerprint, transactionFingerprint, ...identity } = tx;
  return identity;
}
function checkPublication(journal, application, floor, reservation) {
  const [, reserved, , observed] = journal;
  require(reserved.transactionFingerprint === floor.committedTransactionFingerprint);
  const evidence = observed.publicationEvidence;
  require(evidence.floorFingerprint === reservation.floorFingerprint);
  require(application.schemaVersion === 3 && application.evidenceProfile === EVIDENCE_PROFILE &&
    application.artifactKind === 'application' && application.layoutSha256 === digest(evidence.layoutSha256) &&
    application.settlementFingerprint === observed.transactionFingerprint &&
    evidence.expectedAbsent === true && evidence.archiveSha256 === application.artifactFingerprint &&
    same(evidence.sourceIdentity, application.directoryIdentity));
  return evidence.destinationRootIdentity;
}
export function validateFirstInstallSnapshot(snapshot, candidate, binding, expectedBoot) {
  exact(snapshot, ['atBootNs', 'bootId', 'actor', 'controlRootIdentity', 'records', 'history', 'journalEntries', 'absences']);
  const subject = candidate.subjects, management = subject.roles.management.value;
  tick(snapshot.atBootNs); require(snapshot.bootId === expectedBoot);
  actor(snapshot.actor, Number(management.slice(4)), binding.collectors.management);
  validateServiceNativeIdentity(snapshot.controlRootIdentity, 'linux', 'service-control-directory');
  require(snapshot.controlRootIdentity.owner === management);
  const names = paths(subject.serviceKey); exact(snapshot.records, Object.keys(names));
  const validators = { manifest: validateServiceManifest, resource: validateServiceResourceProof, startup: validateServiceStartupProof,
    references: validateServiceReferenceRecord, journalHead: validateServiceJournalHead, applicationFloor: validateServiceSequenceFloor,
    applicationWitness: validateServiceFloorWitness, registration: validateServiceStoreRegistration,
    incarnation: validateServiceStoreRegistrationIncarnation };
  const records = Object.fromEntries(Object.entries(names).map(([key, path]) => [key, record(snapshot.records[key], path, validators[key], management)]));
  for (const key of ['manifest', 'resource', 'startup', 'references', 'journalHead']) scope(records[key], subject);
  const { manifest, resource, startup, references, journalHead: head, applicationFloor: floor } = records;
  require(same(manifest.roles, subject.roles) && same(manifest.configuration, subject.configuration) &&
    manifest.applicationManifestFingerprint === FIRST_INSTALL_FIXED.applicationFingerprint && resource.applicationManifestFingerprint === FIRST_INSTALL_FIXED.applicationFingerprint &&
    startup.applicationManifestFingerprint === FIRST_INSTALL_FIXED.applicationFingerprint && manifest.resourceProof === resource.resourceProof &&
    startup.resourceProof === resource.resourceProof && resource.configurationFingerprint === manifest.configurationFingerprint &&
    resource.rolesFingerprint === manifest.rolesFingerprint && resource.operation === 'install');
  require(references.current !== null && references.previous === null && references.provisional === null &&
    references.current.transactionId === resource.transactionId && references.current.transactionNonce === resource.transactionNonce &&
    references.current.artifacts[0].manifestFingerprint === FIRST_INSTALL_FIXED.applicationFingerprint &&
    references.current.artifacts[0].artifactFingerprint === FIRST_INSTALL_FIXED.archiveSha256 &&
    references.current.artifacts[0].treeFingerprint === candidate.release.treeFingerprint &&
    references.current.artifacts[0].directoryIdentity.owner === 'uid:0' && references.current.artifacts[1].artifactFingerprint === candidate.template.staged.sha256);
  require(floor.scope === 'application:linux:x64' && floor.highestReservedSequence === 15 && floor.committedSequence === 15 &&
    floor.highestReservedManifestFingerprint === FIRST_INSTALL_FIXED.applicationFingerprint && floor.committedManifestFingerprint === FIRST_INSTALL_FIXED.applicationFingerprint &&
    floor.committedPublicationFingerprint === references.current.artifacts[0].bindingFingerprint && floor.activeReservation === null &&
    floor.committedTransactionId === resource.transactionId && floor.committedTransactionNonce === resource.transactionNonce);
  require(Array.isArray(snapshot.journalEntries) && snapshot.journalEntries.length > 0 && snapshot.journalEntries.length <= 256);
  const journal = snapshot.journalEntries.map((item, index) => record(item,
    `${CONTROL}/transaction/${subject.serviceKey}/entry-${String(index + 1).padStart(16, '0')}.json`, validateServiceTransaction, management));
  validateLinuxPackageJournalPrefix(journal);
  const initial = journal[0], committed = journal.at(-1);
  journal.forEach((tx) => {
    scope(tx, subject); require(tx.schemaVersion === 3 && tx.evidenceProfile === binding.evidenceProfile &&
      tx.operation === 'install' && same(transactionIdentity(tx), transactionIdentity(initial)));
  });
  require(committed.phase === 'committed' && head.sequence === journal.length &&
    head.transactionId === committed.transactionId && head.transactionNonce === committed.transactionNonce &&
    head.transactionFingerprint === committed.transactionFingerprint && head.previousJournalFingerprint === committed.previousJournalFingerprint);
  require(initial.transactionId === resource.transactionId && initial.transactionNonce === resource.transactionNonce &&
    initial.final.manifestFingerprint === manifest.manifestFingerprint && initial.final.resourceProof === resource.resourceProof &&
    initial.final.applicationManifestFingerprint === FIRST_INSTALL_FIXED.applicationFingerprint &&
    initial.candidate.releaseTreeFingerprint === candidate.release.treeFingerprint && initial.candidate.releaseSequence === 15 &&
    startup.transactionId === initial.transactionId);
  const reservation = checkHistory(snapshot, records, journal, management);
  const destinationRootIdentity = checkPublication(journal, references.current.artifacts[0], floor, reservation);
  const missing = [`${CONTROL}/manifest/${subject.serviceKey}/previous.json`, `${CONTROL}/manifest/${subject.serviceKey}/previous-resource.json`,
    `${CONTROL}/manual/${subject.serviceKey}`, `${CONTROL}/tombstone/${subject.serviceKey}`].sort(utf8Compare);
  require(Array.isArray(snapshot.absences) && snapshot.absences.length === missing.length);
  snapshot.absences.forEach((item, index) => {
    exact(item, ['path', 'parentPath', 'parentIdentity', 'missingSegments']);
    require(item.path === missing[index]); linuxPath(item.parentPath);
    require(item.parentPath.startsWith(`${CONTROL}/`) && Array.isArray(item.missingSegments) && item.missingSegments.length >= 1 &&
      item.missingSegments.every((part) => typeof part === 'string' && part && !/[\/\\]/.test(part) && part !== '.' && part !== '..') &&
      `${item.parentPath}/${item.missingSegments.join('/')}` === item.path);
    validateServiceNativeIdentity(item.parentIdentity, 'linux', 'service-control-directory'); require(item.parentIdentity.owner === management);
  });
  return { ...records, journal, initial, committed, destinationRootIdentity };
}

export { CONTROL, JSON_LIMITS, digest, exact, hash, invalid, jsonHash, linuxPath, require, same, tick };
