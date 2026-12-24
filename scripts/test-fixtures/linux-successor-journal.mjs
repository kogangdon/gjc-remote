import assert from 'node:assert/strict';
import { createSuccessorEvidenceFenceProvider } from './linux-successor-evidence.mjs';
import { canonicalJsonBytes, canonicalJsonHash as hash, isHex64 } from '../../shared/strict-json.js';
import {
  buildServiceArtifactBinding, buildServiceCandidateProof, buildServiceFinalProof, serviceJournalHeadFingerprint,
  buildServiceManifest, buildServiceOldProof, buildServiceResourceProof, buildServiceTombstone, buildServiceStartupProof,
  validateLinuxPackageJournalPrefix, validateServiceTransaction, validateServiceReferenceRecord,
} from '../../shared/service-lifecycle-envelope.js';
import {
  appendLinuxSuccessorEntry, checkLinuxSuccessorReferences, headLinuxSuccessorEntry, inspectLinuxSuccessorJournal,
  nextLinuxSuccessorStep, planLinuxSuccessorTransaction, projectLinuxSuccessorReferences,
} from '../linux-successor-journal.mjs';
import { linuxSuccessorG1PhysicalFingerprint } from '../linux-successor-evidence.mjs';

const encode = value => canonicalJsonBytes(value, { maxBytes: 16 << 20, maxNodes: 500000, maxDepth: 48 });
const fingerprint = value => hash(value, { maxBytes: 16 << 20, maxNodes: 500000, maxDepth: 48 });
const invalid = /LINUX_SUCCESSOR_JOURNAL_INVALID/;
const releaseActions = ['reserve', 'publish-release', 'commit-floor', 'verify-publications', 'protect-provisional'];
const stop = ['unlink-enable', 'suppress-old', 'reload-old', 'stop-old', 'prove-quiescence'];
const trial = ['publish-trial', 'reload-trial', 'start-trial', 'observe-startup', 'arm-restart', 'reload-restart', 'enable', 'reload-enabled'];
const previous = ['remove-previous-manifest', 'remove-previous-resource'];
const activate = ['retain-old-resource', 'retain-old-manifest', 'publish-current-resource', 'publish-current-manifest', 'promote-references'];
const remove = ['publish-tombstone', 'remove-dropin', 'remove-directory', 'reload-removed', 'verify-instance-absent', 'remove-startup'];
const retire = ['remove-current-manifest', 'remove-current-resource', 'release-references'];

function history(anchor, direct, fenceHeadSha256, scenario = direct ? 'direct' : 'full', limit = Infinity, successor) {
  const { records, journalEntries } = anchor.snapshot;
  const first = journalEntries.at(-1).value;
  const scope = { serviceKey: first.serviceKey, component: 'daemon', platform: 'linux', architecture: 'x64' };
  const original = records.references.value.current.artifacts[0];
  const directoryIdentity = { ...original.directoryIdentity, inode: '904' };
  const next = successor ?? buildServiceArtifactBinding({ artifactKind: 'application', rootKind: 'releases',
    artifactFingerprint: hash('archive B'), manifestFingerprint: hash('manifest B'), treeFingerprint: hash('tree B'),
    directoryIdentity, directoryIdentityFingerprint: hash(directoryIdentity) }, 'linux');
  const slot = (tx, binding) => ({ generation: tx.serviceGeneration, transactionId: tx.transactionId,
    transactionNonce: tx.transactionNonce, bindingFingerprint: binding.bindingFingerprint });
  const references = { current: slot(first, original), previous: null, provisional: null };
  const entries = [];
  let manifest = records.manifest.value, resource = records.resource.value;
  let startup = records.startup.value, older = null, reservation;
  let last = first.final, floor = 15, tombstoneFingerprint = null;
  const origin = records.journalHead.value;
  const anchorFingerprint = fingerprint(anchor);
  function pairFor(prefix) {
    const tail = prefix.at(-1);
    const head = tail ? { ...origin, serviceGeneration: tail.serviceGeneration, transactionId: tail.transactionId,
      transactionNonce: tail.transactionNonce, sequence: origin.sequence + prefix.length,
      transactionFingerprint: tail.transactionFingerprint, previousJournalFingerprint: tail.previousJournalFingerprint } : origin;
    if (tail) head.headFingerprint = serviceJournalHeadFingerprint(head);
    const retained = { anchorFingerprint, headFingerprint: head.headFingerprint, pendingFingerprint: null };
    return [encode({ anchor, entries: prefix, head }), encode(retained)];
  }
  const operations = direct ? ['uninstall'] : ['update', 'rollback', 'uninstall'];
  for (const [index, operation] of operations.entries()) {
    const serviceGeneration = index + 2;
    const identity = { serviceGeneration, operation, transactionId: `test-${serviceGeneration}`,
      transactionNonce: String(serviceGeneration).repeat(32) };
    const { finalFingerprint, ...fields } = last;
    const old = buildServiceOldProof(fields, 'linux');
    const removing = operation === 'uninstall';
    const publication = operation === 'update' ? next : original;
    const candidate = removing ? buildServiceCandidateProof({ disposition: 'none', applicationManifestFingerprint: null,
      shawlManifestFingerprint: null, releaseSequence: 0, releaseTreeFingerprint: null, compatibilityFingerprint: null }, 'linux')
      : buildServiceCandidateProof({ ...first.candidate, applicationManifestFingerprint: publication.manifestFingerprint,
        releaseTreeFingerprint: publication.treeFingerprint, releaseSequence: operation === 'update' ? 16 : 15 }, 'linux');
    const beforeResource = resource.platformResourceFingerprint;
    const current = manifest;
    const afterResource = removing ? null : operation === 'update' ? hash('live B') : first.transition.expectedAfterResourceFingerprint;
    if (!removing) {
      resource = buildServiceResourceProof({ ...resource, ...identity, applicationManifestFingerprint: candidate.applicationManifestFingerprint,
        platformResourceFingerprint: afterResource, predecessorResourceProof: resource.resourceProof });
      manifest = buildServiceManifest({ ...manifest, serviceGeneration, predecessorManifestFingerprint: manifest.manifestFingerprint,
        applicationManifestFingerprint: candidate.applicationManifestFingerprint, resourceProof: resource.resourceProof });
    }
    last = buildServiceFinalProof(removing ? { disposition: 'absent', manifestFingerprint: null, resourceProof: null,
      applicationManifestFingerprint: null, shawlManifestFingerprint: null, serviceGeneration: 0, activation: 'disabled-not-startable' }
      : { ...first.final, serviceGeneration, manifestFingerprint: manifest.manifestFingerprint,
        resourceProof: resource.resourceProof, applicationManifestFingerprint: candidate.applicationManifestFingerprint }, 'linux');
    const trialA = first.transition.platformResourceFingerprint;
    const trialB = hash({ kind: 'linux-service-resource/v1', component: 'daemon', serviceKey: first.serviceKey,
      botUnitSha256: null, templateSha256: anchor.installation.templateSha256,
      dropinSha256: 'c'.repeat(64), enablementLink: 'absent' });
    const plan = { old, candidate, final: last, beforeResource, afterResource,
      suppressedOld: operation === 'rollback' ? trialB : trialA,
      suppressedCandidate: removing ? null : operation === 'update' ? trialB : trialA,
      authorityFingerprint: operation === 'update' && (scenario === 'r1' || scenario === 'r2')
        ? hash({ ...identity, anchorFingerprint, stopPoint: scenario.toUpperCase() })
        : hash(['authority', index]) };
    let ordinal = 0;
    function append(action, substep, evidence = null) {
      const previousJournalFingerprint = (entries.at(-1) ?? first).transactionFingerprint;
      const entryOrdinal = ordinal++;
      const position = Object.freeze({ sequence: origin.sequence + entries.length + 1, serviceGeneration,
        operation, transactionId: identity.transactionId, transactionNonce: identity.transactionNonce, ordinal: entryOrdinal, action, substep });
      const entry = { schemaVersion: 4, kind: 'service-lifecycle-transaction', profile: 'linux-daemon-successor-v1',
        serviceKey: first.serviceKey, ...identity, anchorFingerprint, plan, ordinal: entryOrdinal, action, substep, evidence,
        fenceHeadSha256: '0'.repeat(64), floor, references: structuredClone(references), tombstoneFingerprint,
        previousJournalFingerprint };
      const provisional = { ...entry, transactionFingerprint: hash(entry) };
      let publicationRevalidation = null;
      if (scenario === 'r1' && operation === 'update' && action === 'commit-floor' && substep === 'intent') {
        const reserve = entries.find(row => row.operation === 'update' && row.action === 'reserve' && row.substep === 'observed');
        const publication = entries.find(row => row.operation === 'update' && row.action === 'publish-release' && row.substep === 'observed');
        if (!reserve || !publication) throw new Error('fixture: R1 publication revalidation has no reservation');
        const bind = item => ({ manifestFingerprint: item.manifestFingerprint,
          releaseTreeFingerprint: item.treeFingerprint, bindingFingerprint: item.bindingFingerprint });
        publicationRevalidation = { point: 'R1', mode: 'read-only',
          transaction: { serviceGeneration: publication.serviceGeneration, operation: publication.operation,
            transactionId: publication.transactionId, transactionNonce: publication.transactionNonce },
          reservationFingerprint: reserve.evidence, current: bind(records.references.value.current.artifacts[0]),
          candidate: bind(publication.evidence) };
      }
      const [document, retained] = pairFor([...entries, provisional]);
      const fence = fenceHeadSha256(Object.freeze({
        scenario,
        bootId: anchor.boot,
        position,
        operation,
        serviceGeneration,
        transactionId: identity.transactionId,
        transactionNonce: identity.transactionNonce,
        ordinal: entryOrdinal,
        action,
        substep,
        evidence: structuredClone(evidence),
        previousJournalFingerprint,
        document,
        retained,
        publicationRevalidation,
      }));
      if (!isHex64(fence)) throw new Error('fixture: fenceHeadSha256 must be a lowercase SHA-256 digest');
      if (entries.some(entry => entry.fenceHeadSha256 === fence)) throw new Error('fixture: fenceHeadSha256 must be unique');
      entry.fenceHeadSha256 = fence;
      const committed = { ...entry, transactionFingerprint: hash(entry) };
      entries.push(committed);
      return committed.transactionFingerprint;
    }
    const actions = removing ? [...stop, ...remove, ...(direct ? [] : previous), ...retire]
      : operation === 'update' ? [...releaseActions, ...stop, ...trial, ...activate]
        : ['verify-publications', ...stop, ...trial, ...previous, ...activate];
    const transaction = append('prepared', 'none');
    const start = { startBoundaryMs: serviceGeneration * 10000, processEpochFingerprint: hash(['epoch', serviceGeneration]) };
    for (const action of actions) {
      const intent = append(action, 'intent');
      append(action, 'action');
      if (entries.length === limit) return entries;
      let evidence = hash([action, serviceGeneration]);
      switch (action) {
        case 'reserve':
          reservation = hash({ previousFloor: records.applicationFloor.value.floorFingerprint, transaction,
            candidate: candidate.candidateFingerprint, sequence: 16 });
          evidence = reservation;
          break;
        case 'publish-release': evidence = next; break;
        case 'commit-floor': floor = 16; evidence = hash({ reservation, binding: next.bindingFingerprint, sequence: 16 }); break;
        case 'verify-publications':
          evidence = hash({ current: references.current.bindingFingerprint, candidate: publication.bindingFingerprint, transaction });
          break;
        case 'protect-provisional': references.provisional = slot(identity, next); evidence = next.bindingFingerprint; break;
        case 'suppress-old': evidence = plan.suppressedOld; break;
        case 'publish-trial': evidence = plan.suppressedCandidate; break;
        case 'reload-enabled': evidence = afterResource; break;
        case 'start-trial': evidence = start; break;
        case 'observe-startup':
          startup = buildServiceStartupProof({ ...startup, ...start, serviceGeneration, transactionId: identity.transactionId,
            applicationManifestFingerprint: candidate.applicationManifestFingerprint, resourceProof: resource.resourceProof,
            observedAtMs: start.startBoundaryMs + 100, expiresAtMs: start.startBoundaryMs + 60000,
            platformEvidenceFingerprint: hash(['manager', index]), applicationEvidenceFingerprint: hash(['pong', index]) });
          evidence = startup;
          break;
        case 'remove-startup': evidence = startup.startupProof; break;
        case 'remove-previous-manifest': evidence = older.manifestFingerprint; break;
        case 'remove-previous-resource': evidence = older.resourceProof; break;
        case 'remove-current-manifest':
        case 'retain-old-manifest': evidence = current.manifestFingerprint; break;
        case 'remove-current-resource':
        case 'retain-old-resource': evidence = current.resourceProof; break;
        case 'publish-current-resource': evidence = resource; break;
        case 'publish-current-manifest': evidence = manifest; break;
        case 'promote-references':
          references.previous = references.current;
          references.current = slot(identity, publication);
          references.provisional = null;
          evidence = hash(references);
          break;
        case 'publish-tombstone':
          evidence = buildServiceTombstone({ ...scope, serviceGeneration, transactionId: identity.transactionId,
            transactionFingerprint: intent, resourceProof: old.resourceProof, currentManifestFingerprint: old.manifestFingerprint,
            applicationSequenceFloor: floor, shawlSequenceFloor: null });
          tombstoneFingerprint = evidence.tombstoneFingerprint;
          break;
        case 'release-references':
          references.current = null;
          references.previous = null;
          evidence = tombstoneFingerprint;
          break;
      }
      append(action, 'observed', evidence);
    }
    append('committed', 'observed');
    older = current;
  }
  return entries;
}

function journalInput(anchor, origin, entries, pending = 0, changes = {}, originData = anchor) {
  const anchorFingerprint = fingerprint(anchor);
  const count = entries.length - pending;
  const tail = entries[count - 1];
  const head = tail ? { ...origin, serviceGeneration: tail.serviceGeneration,
    transactionId: tail.transactionId, transactionNonce: tail.transactionNonce, sequence: origin.sequence + count,
    transactionFingerprint: tail.transactionFingerprint, previousJournalFingerprint: tail.previousJournalFingerprint } : origin;
  if (tail) head.headFingerprint = serviceJournalHeadFingerprint(head);
  const pins = { anchorFingerprint, headFingerprint: head.headFingerprint,
    pendingFingerprint: pending ? entries.at(-1).transactionFingerprint : null, ...changes };
  return [encode({ anchor: originData, entries, head }), encode(pins)];
}

function generateJournalInput(anchor, origin, expectedEntries) {
  let [documentBytes, retainedBytes] = journalInput(anchor, origin, []);
  for (const expected of expectedEntries) {
    if (expected.ordinal === 0) {
      const release = expected.operation === 'update';
      documentBytes = planLinuxSuccessorTransaction(documentBytes, retainedBytes, {
        fenceHeadSha256: expected.fenceHeadSha256,
        operation: expected.operation,
        transactionId: expected.transactionId,
        transactionNonce: expected.transactionNonce,
        authorityFingerprint: expected.plan.authorityFingerprint,
        candidate: release ? {
          applicationManifestFingerprint: expected.plan.candidate.applicationManifestFingerprint,
          releaseTreeFingerprint: expected.plan.candidate.releaseTreeFingerprint,
          compatibilityFingerprint: expected.plan.candidate.compatibilityFingerprint,
        } : null,
        suppressedCandidate: release ? expected.plan.suppressedCandidate : null,
        afterResource: release ? expected.plan.afterResource : null,
      });
    } else {
      const observed = expected.substep === 'observed' && expected.action !== 'committed';
      documentBytes = appendLinuxSuccessorEntry(documentBytes, retainedBytes, {
        fenceHeadSha256: expected.fenceHeadSha256, ...(observed ? { evidence: expected.evidence } : {}),
      });
    }

    const pendingDocument = JSON.parse(documentBytes);
    const pendingEntry = pendingDocument.entries.at(-1);
    assert.deepEqual(pendingEntry, expected);
    const pendingRetained = encode({ ...JSON.parse(retainedBytes), pendingFingerprint: pendingEntry.transactionFingerprint });
    const headBytes = headLinuxSuccessorEntry(documentBytes, pendingRetained);
    const head = JSON.parse(headBytes);
    documentBytes = encode({ anchor: pendingDocument.anchor, entries: pendingDocument.entries, head });
    retainedBytes = encode({ ...JSON.parse(retainedBytes), headFingerprint: head.headFingerprint, pendingFingerprint: null });
    inspectLinuxSuccessorJournal(documentBytes, retainedBytes);
  }
  return { documentBytes, retainedBytes };
}

export function successorJournalFloorInput(snapshot, candidate, stage, successor) {
  assert.ok(stage === 'reserve' || stage === 'commit');
  const anchor = externalAnchor(snapshot, candidate);
  const entries = history(anchor, false, createSuccessorEvidenceFenceProvider().fenceHeadSha256,
    'full', stage === 'reserve' ? 3 : 9, successor);
  return generateJournalInput(anchor, snapshot.records.journalHead.value, entries);
}

function externalAnchor(snapshot, candidate) {
  const installation = { serviceKey: candidate.subjects.serviceKey, roles: candidate.subjects.roles,
    configuration: candidate.subjects.configuration, treeFingerprint: candidate.release.treeFingerprint,
    templateSha256: candidate.template.staged.sha256 };
  const anchor = { machine: 'b'.repeat(32), boot: snapshot.bootId, collector: snapshot.actor.codeSha256,
    physicalFingerprint: '0'.repeat(64), snapshot, installation,
  };
  const serviceKey = installation.serviceKey;
  const g1Process = { pid: 42001, startTicks: '123456' };
  const g1Objects = { dropin: { dev: '2049', ino: '1001', mode: '33188', uid: '0', sha256: '8'.repeat(64) },
    enablementLink: { dev: '2049', ino: '1002', mode: '33188', uid: '0', sha256: hash({ label: 'object' }) },
    template: { dev: '2049', ino: '1003', mode: '33188', uid: '0', sha256: installation.templateSha256 } };
  const g1Sample = { sampler: { pid: 777, startTicks: '9999' },
    manager: { InvocationID: 'c'.repeat(32), MainPID: String(g1Process.pid),
      ExecMainPID: String(g1Process.pid), ControlGroup: `/system.slice/gjc-remote-daemon@${serviceKey}.service` },
    process: g1Process, cgroupExists: true, objects: g1Objects };
  anchor.physicalFingerprint = linuxSuccessorG1PhysicalFingerprint(anchor, g1Sample);
  return anchor;
}

export function exerciseSuccessorJournal(snapshot, candidate, { fenceHeadSha256 } = {}) {
  if (typeof fenceHeadSha256 !== 'function') throw new TypeError('fixture: fenceHeadSha256 callback is required');
  const anchor = externalAnchor(snapshot, candidate);
  const { installation } = anchor;
  const { serviceKey } = installation;
  const anchorFingerprint = fingerprint(anchor);
  const origin = snapshot.records.journalHead.value;
  const input = (entries, pending = 0, changes = {}, originData = anchor) =>
    journalInput(anchor, origin, entries, pending, changes, originData);
  const inspect = (...args) => inspectLinuxSuccessorJournal(...input(...args));
  const exercised = new Set();
  const documents = {};
  for (const direct of [false, true]) {
    const scenario = direct ? 'direct' : 'full';
    const entries = history(anchor, direct, fenceHeadSha256, scenario);
    assert.ok(entries.every(entry => isHex64(entry.fenceHeadSha256)));
    assert.equal(new Set(entries.map(entry => entry.fenceHeadSha256)).size, entries.length);
    // Prefixes as [document, retained] bytes. A published prefix has no pending entry.
    const cut = (operation, action, extra = 0, pending = 0, substep = 'observed') => input(entries.slice(0, extra + 1 + entries.findIndex(row =>
      row.operation === operation && row.action === action && row.substep === substep)), pending);
    documents[direct ? 'direct' : 'full'] = input(entries);
    if (!direct) Object.assign(documents, { update: cut('update', 'committed'), rollback: cut('rollback', 'committed'),
      r1: cut('update', 'publish-release'), r1next: cut('update', 'commit-floor'), r2: cut('update', 'stop-old'),
      r2next: cut('update', 'stop-old', 1), r2action: cut('update', 'stop-old', 0, 0, 'action'), r1action: cut('update', 'publish-release', 0, 0, 'action'), r1pending: cut('update', 'publish-release', 1, 1),
      r2pending: cut('update', 'stop-old', 1, 1),
      pending: cut('update', 'committed', 1, 1) });
    const first = snapshot.records.references.value;
    let priorBytes = encode(first);
    const publication = entries.find(row => row.action === 'publish-release' && row.substep === 'observed')?.evidence;
    for (const [i, tx] of entries.entries()) {
      if (tx.substep !== 'observed' || !['protect-provisional','promote-references','release-references'].includes(tx.action)) continue;
      const pending = input(entries.slice(0, i + 1), 1);
      const published = input(entries.slice(0, i + 1));
      checkLinuxSuccessorReferences(...pending, priorBytes);
      assert.throws(() => checkLinuxSuccessorReferences(...published, priorBytes), invalid);
      const bytes = projectLinuxSuccessorReferences(...published);
      checkLinuxSuccessorReferences(...published, bytes);
      assert.throws(() => checkLinuxSuccessorReferences(...pending, bytes), invalid);
      const record = JSON.parse(bytes);
      assert.throws(() => validateServiceReferenceRecord(record));
      assert.equal(record.schemaVersion, 4);
      assert.equal(record.anchorFingerprint, anchorFingerprint);
      assert.equal(record.serviceGeneration, tx.references.current?.generation ?? tx.serviceGeneration);
      for (const slot of ['current', 'previous', 'provisional']) {
        const label = tx.references[slot];
        if (!label) { assert.equal(record[slot], null); continue; }
        const { slotFingerprint, ...body } = record[slot];
        assert.equal(slotFingerprint, hash(body));
        assert.equal(body.serviceGeneration, label.generation);
        assert.equal(body.transactionId, label.transactionId);
        assert.equal(body.transactionNonce, label.transactionNonce);
        assert.deepEqual(body.artifacts[0], label.generation === 2 ? publication : first.current.artifacts[0]);
        assert.deepEqual(body.artifacts[1], first.current.artifacts[1]);
      }
      const { referenceRecordFingerprint, ...body } = record;
      assert.equal(referenceRecordFingerprint, hash(body));
      const mutations = [r => { r.serviceGeneration = 0; }, r => { r.anchorFingerprint = hash('other'); }];
      if (record.current) mutations.push(
        r => { r.current.transactionNonce = 'a'.repeat(32); },
        r => { r.current.artifacts[1] = buildServiceArtifactBinding({ ...r.current.artifacts[1], artifactFingerprint: hash('different template') }, 'linux'); },
        r => {
          const app = r.current.artifacts[0];
          const change = app.schemaVersion === 3 ? { settlementFingerprint: hash('wrong settlement') } : { treeFingerprint: hash('wrong B') };
          r.current.artifacts[0] = buildServiceArtifactBinding({ ...app, ...change }, 'linux');
        });
      for (const mutate of mutations) {
        const altered = structuredClone(body);
        mutate(altered);
        if (altered.current) {
          delete altered.current.slotFingerprint;
          altered.current.slotFingerprint = hash(altered.current);
        }
        const tampered = encode({ ...altered, referenceRecordFingerprint: hash(altered) });
        assert.throws(() => checkLinuxSuccessorReferences(...published, tampered), invalid);
      }
      priorBytes = bytes;
    }
    checkLinuxSuccessorReferences(...input(entries), priorBytes);
    // Nothing has changed the references before the first observed change.
    const g1Bytes = encode(first);
    const firstChange = entries.findIndex(row => row.substep === 'observed' &&
      ['protect-provisional', 'release-references'].includes(row.action));
    assert.ok(firstChange > 0);
    for (const count of [0, 1, firstChange]) {
      assert.deepEqual(projectLinuxSuccessorReferences(...input(entries.slice(0, count))), g1Bytes);
    }
    // The references API refuses the same shared, proxied or relabelled bytes.
    const published = input(entries);
    const shared = Buffer.from(new SharedArrayBuffer(priorBytes.length));
    shared.set(priorBytes);
    const disguised = Buffer.from(shared.buffer);
    Object.defineProperty(disguised, 'buffer', { value: new ArrayBuffer(priorBytes.length) });
    const relabelled = Buffer.from(encode({ other: true }));
    Object.defineProperty(relabelled, 'length', { value: priorBytes.length });
    Object.defineProperty(relabelled, 'valueOf', { value: () => priorBytes });
    for (const candidate of [shared, disguised, relabelled, new Proxy(priorBytes, {}), new Uint8Array(priorBytes),
      priorBytes.toString(), Buffer.alloc(0), null, Buffer.concat([priorBytes, Buffer.from(' ')])]) {
      assert.throws(() => checkLinuxSuccessorReferences(...published, candidate), invalid);
    }
    for (const position of [0, 1]) {
      const forged = [...published];
      const copy = Buffer.from(new SharedArrayBuffer(forged[position].length));
      copy.set(forged[position]);
      forged[position] = copy;
      assert.throws(() => inspectLinuxSuccessorJournal(...forged), invalid);
      assert.throws(() => projectLinuxSuccessorReferences(...forged), invalid);
      assert.throws(() => checkLinuxSuccessorReferences(...forged, priorBytes), invalid);
    }
    assert.throws(() => validateServiceTransaction(entries[0]));
    assert.throws(() => validateLinuxPackageJournalPrefix([...snapshot.journalEntries.map(row => row.value), entries[0]]));
    for (let i = 0; i <= entries.length; i++) {
      const actual = inspect(entries.slice(0, i));
      assert.equal(actual.generation, entries[i - 1]?.serviceGeneration ?? 1);
      assert.equal(actual.committed, !i || entries[i - 1].action === 'committed');
      assert.equal(actual.removed, i === entries.length);
      if (i < entries.length) {
        const oneAhead = inspect(entries.slice(0, i + 1), 1);
        assert.deepEqual(oneAhead, { ...actual, pending: true });
      }
    }
    assert.equal(inspect(entries).floor, direct ? 15 : 16);
    assert.throws(() => inspect(entries, 2), invalid);
    assert.throws(() => inspect(entries, 1, { pendingFingerprint: hash('substitute') }), invalid);
    assert.throws(() => inspect(entries, 0, { headFingerprint: hash('wrong') }), invalid);
    assert.throws(() => inspect(entries.slice(1)), invalid);
    assert.throws(() => inspect([...entries.slice(0, 2), ...entries.slice(1)]), invalid);
    const invalidTail = (index, change) => {
      const { transactionFingerprint, ...body } = structuredClone(entries[index]);
      change(body);
      const forged = { ...body, transactionFingerprint: hash(body) };
      const prefix = [...entries.slice(0, index), forged];
      assert.throws(() => inspect(prefix), invalid);
      assert.throws(() => inspect(prefix, 1), invalid);
      // A forged entry yields no projection, published or merely pending,
      // although the entries before it are valid on their own.
      for (const pending of [0, 1]) {
        const forgedInput = input(prefix, pending);
        assert.throws(() => projectLinuxSuccessorReferences(...forgedInput), invalid);
        assert.throws(() => checkLinuxSuccessorReferences(...forgedInput, g1Bytes), invalid);
      }
      assert.ok(projectLinuxSuccessorReferences(...input(prefix.slice(0, index))).length > 0);
    };
    // Wrong retained commitments never release a projection either.
    for (const [pending, changes] of [[1, { pendingFingerprint: hash('substitute') }], [1, { pendingFingerprint: null }],
      [0, { pendingFingerprint: entries.at(-1).transactionFingerprint }], [0, { headFingerprint: hash('wrong') }],
      [0, { anchorFingerprint: hash('wrong') }]]) {
      assert.throws(() => projectLinuxSuccessorReferences(...input(entries, pending, changes)), invalid);
    }
    assert.throws(() => projectLinuxSuccessorReferences(...input(entries, 2)), invalid);
    invalidTail(0, row => { row.transactionNonce = origin.transactionNonce; });
    invalidTail(0, row => { row.transactionId = 'bad:id'; });
    invalidTail(0, row => { row.plan.suppressedOld = hash('substitute'); });
    invalidTail(0, row => { row.anchorFingerprint = hash('other anchor'); });
    invalidTail(0, row => { row.fenceHeadSha256 = 'not-a-fence'; });
    invalidTail(1, row => { row.fenceHeadSha256 = entries[0].fenceHeadSha256; });
    invalidTail(0, row => { row.plan.old = buildServiceOldProof({ ...row.plan.old, resourceProof: hash('other') }, 'linux'); });
    invalidTail(1, row => { row.action = 'release-references'; });
    invalidTail(2, row => { row.transactionId = 'substitute'; });
    invalidTail(3, row => { row.ordinal++; });
    invalidTail(entries.length - 1, row => { row.tombstoneFingerprint = null; });
    const at = (action, generation) => entries.findIndex(row => row.action === action && row.substep === 'observed' && row.serviceGeneration === generation);
    invalidTail(at('remove-current-resource', direct ? 2 : 4), row => { row.references.current = null; });
    if (!direct) {
      invalidTail(0, row => {
        row.plan.final = buildServiceFinalProof({ ...row.plan.final, resourceProof: row.plan.old.resourceProof,
          manifestFingerprint: row.plan.old.manifestFingerprint }, 'linux');
      });
      invalidTail(at('reserve', 2), row => { row.evidence = snapshot.records.applicationFloor.value.floorFingerprint; });
      invalidTail(at('publish-release', 2), row => {
        const a = snapshot.records.references.value.current.artifacts[0];
        const directoryIdentity = { ...a.directoryIdentity, securitySha256: hash('substitute') };
        row.evidence = buildServiceArtifactBinding({ ...row.evidence, directoryIdentity,
          directoryIdentityFingerprint: hash(directoryIdentity) }, 'linux');
      });
      invalidTail(at('verify-publications', 3), row => { row.evidence = entries[at('verify-publications', 2)].evidence; });
      invalidTail(at('observe-startup', 2), row => { row.evidence = snapshot.records.startup.value; });
      invalidTail(at('start-trial', 2), row => { row.evidence.startBoundaryMs = Number.MAX_SAFE_INTEGER; });
      for (const field of ['applicationEvidenceFingerprint', 'platformEvidenceFingerprint']) {
        invalidTail(at('observe-startup', 3), row => {
          row.evidence = buildServiceStartupProof({ ...row.evidence, [field]: snapshot.records.startup.value[field] });
        });
      }
      invalidTail(at('remove-startup', 4), row => { row.evidence = snapshot.records.startup.value.startupProof; });
      invalidTail(at('remove-previous-resource', 3), row => { row.evidence = row.plan.old.resourceProof; });
      invalidTail(at('suppress-old', 2), row => { row.evidence = row.plan.suppressedCandidate; });
      invalidTail(at('publish-trial', 2), row => { row.evidence = row.plan.suppressedOld; });
      invalidTail(at('promote-references', 3), row => { row.references.current.bindingFingerprint = hash('new binding for A'); row.evidence = hash(row.references); });
      invalidTail(at('committed', 3), row => { row.floor = 15; });
      invalidTail(at('committed', 2) + 1, row => { row.plan.candidate = entries[0].plan.candidate; });
    }
    const { transactionFingerprint, ...body } = entries[0];
    const extra = { ...body, previousJournalFingerprint: entries.at(-1).transactionFingerprint };
    assert.throws(() => inspect([...entries, { ...extra, transactionFingerprint: hash(extra) }]), invalid);

    // Generation. Drive the generator with only what the history cannot know
    // and compare every entry and head it proposes with the hand-built history
    // above, byte for byte. The generator never publishes: this loop plays the
    // store by accepting the pending entry together with its head. Every
    // replay verifies the whole G1 snapshot again, so a refusal that depends on
    // the step runs at the first entry of each action and substep, and one that
    // does not depend on it runs once per transaction.
    const built = [];
    const parts = () => input(built);
    // A refusal is the module error. A defect of the generator (an undefined
    // identifier) is rethrown as itself and fails these assertions.
    const refuses = (run, name) => assert.throws(run, (error) => {
      assert.equal(error.constructor, Error, name);
      assert.equal(error.message, 'LINUX_SUCCESSOR_JOURNAL_INVALID', name);
      return true;
    }, name);
    // A value of the same kind as the evidence but different from it.
    const different = (evidence) => (typeof evidence === 'string' ? hash(`not ${evidence}`)
      : { ...evidence, [Object.keys(evidence)[0]]: hash('not the observation') });
    assert.equal(nextLinuxSuccessorStep(...parts()), null);
    for (const [index, row] of entries.entries()) {
      const before = parts();
      let document;
      if (row.ordinal === 0) {
        const release = row.operation === 'update';
        const request = { operation: row.operation, transactionId: row.transactionId, transactionNonce: row.transactionNonce,
          authorityFingerprint: row.plan.authorityFingerprint,
          fenceHeadSha256: row.fenceHeadSha256,
          candidate: release ? { applicationManifestFingerprint: row.plan.candidate.applicationManifestFingerprint,
            releaseTreeFingerprint: row.plan.candidate.releaseTreeFingerprint,
            compatibilityFingerprint: row.plan.candidate.compatibilityFingerprint } : null,
          suppressedCandidate: release ? row.plan.suppressedCandidate : null, afterResource: release ? row.plan.afterResource : null };
        // A transaction cannot be appended, only planned, and nothing is pending to publish.
        refuses(() => appendLinuxSuccessorEntry(...before, {}), 'append without a transaction');
        refuses(() => appendLinuxSuccessorEntry(...before, { evidence: hash('none') }), 'append without a transaction');
        refuses(() => headLinuxSuccessorEntry(...before), 'head without a pending entry');
        for (const change of [{ operation: row.operation === 'uninstall' ? 'update' : 'uninstall' }, { authorityFingerprint: 'x' },
          { transactionNonce: 'short' }, { extra: true }, { operation: 'install' }, { operation: 'recover' },
          ...(release ? [{ afterResource: null }, { candidate: null }, { suppressedCandidate: row.plan.afterResource },
            // The release fields are exactly these three, and its compatibility digest is G1's.
            { candidate: { ...request.candidate, releaseSequence: 16 } },
            { candidate: { applicationManifestFingerprint: request.candidate.applicationManifestFingerprint,
              releaseTreeFingerprint: request.candidate.releaseTreeFingerprint } },
            { candidate: { ...request.candidate, compatibilityFingerprint: hash('another compatibility') } }]
            // Each of the three release inputs alone is refused where the history fixes the release.
            : [{ afterResource: hash('supplied') }, { suppressedCandidate: hash('supplied') }, { candidate: row.plan.candidate }]),
          ...(index > 0 ? [{ transactionId: entries[0].transactionId }, { transactionNonce: entries[0].transactionNonce },
            { authorityFingerprint: entries[0].plan.authorityFingerprint }] : [])]) {
          refuses(() => planLinuxSuccessorTransaction(...before, { ...request, ...change }), JSON.stringify(Object.keys(change)));
        }
        const withoutFence = { ...request };
        delete withoutFence.fenceHeadSha256;
        refuses(() => planLinuxSuccessorTransaction(...before, withoutFence), 'planner requires an explicit fence');
        document = planLinuxSuccessorTransaction(...before, request);
      } else {
        const step = nextLinuxSuccessorStep(...before);
        assert.deepEqual([step.action, step.substep, step.ordinal, step.transactionId, step.serviceGeneration],
          [row.action, row.substep, row.ordinal, row.transactionId, row.serviceGeneration]);
        const observed = row.substep === 'observed' && row.action !== 'committed';
        // The expected value is the hand-built evidence wherever the history fixes it.
        if (observed && step.expected !== null) assert.deepEqual(step.expected, row.evidence);
        const kind = `${row.action}:${row.substep}`;
        if (!exercised.has(kind)) {
          exercised.add(kind);
          if (observed) {
            // An observation is always supplied. Where the history fixes its value,
            // a different observation is refused instead of being overwritten.
            refuses(() => appendLinuxSuccessorEntry(...before, { fenceHeadSha256: row.fenceHeadSha256 }), 'observation omitted');
            refuses(() => appendLinuxSuccessorEntry(...before, { evidence: row.evidence, fenceHeadSha256: row.fenceHeadSha256, extra: true }), 'extra input');
            if (step.expected !== null) {
              refuses(() => appendLinuxSuccessorEntry(...before, { evidence: different(row.evidence),
                fenceHeadSha256: row.fenceHeadSha256 }), `${row.action} differs`);
            }
          } else {
            // An intent, an action and the committed entry take no evidence.
            refuses(() => appendLinuxSuccessorEntry(...before, { evidence: null,
              fenceHeadSha256: row.fenceHeadSha256 }), 'evidence where none belongs');
            refuses(() => appendLinuxSuccessorEntry(...before, { evidence: hash('unasked'),
              fenceHeadSha256: row.fenceHeadSha256 }), 'evidence where none belongs');
          }
        }
        const withoutFence = observed ? { evidence: row.evidence } : {};
        refuses(() => appendLinuxSuccessorEntry(...before, withoutFence), 'append requires an explicit fence');
        if (row.ordinal === 1) {
          // A second transaction is not planned while one is open, and a published entry has no head to make.
          refuses(() => planLinuxSuccessorTransaction(...before, { operation: row.operation, transactionId: 'another',
            transactionNonce: 'f'.repeat(32), authorityFingerprint: hash('another'), candidate: null,
            suppressedCandidate: null, afterResource: null, fenceHeadSha256: hash('another fence') }), 'plan during a transaction');
          refuses(() => headLinuxSuccessorEntry(...before), 'head without a pending entry');
        }
        document = appendLinuxSuccessorEntry(...before, observed ? { evidence: row.evidence,
          fenceHeadSha256: row.fenceHeadSha256 } : { fenceHeadSha256: row.fenceHeadSha256 });
      }
      const proposed = JSON.parse(document).entries;
      assert.equal(proposed.length, built.length + 1);
      assert.deepEqual(proposed.at(-1), row);
      assert.deepEqual(document, input([...built, row], 1)[0]);
      // The proposal is pending. It has no head yet and cannot be extended.
      const pendingParts = input([...built, row], 1);
      if (row.ordinal === 0) {
        assert.equal(inspectLinuxSuccessorJournal(...pendingParts).pending, true);
        refuses(() => nextLinuxSuccessorStep(...pendingParts), 'next on a pending document');
        refuses(() => appendLinuxSuccessorEntry(...pendingParts, {}), 'append on a pending document');
        refuses(() => appendLinuxSuccessorEntry(...pendingParts, { evidence: hash('any') }), 'append on a pending document');
      }
      if (row.action === 'committed' && index + 1 < entries.length) {
        // Even where the next transaction would be legal, it is not planned on top of an unpublished entry.
        const following = entries[index + 1];
        const release = following.operation === 'update';
        refuses(() => planLinuxSuccessorTransaction(...pendingParts, { operation: following.operation,
          transactionId: following.transactionId, transactionNonce: following.transactionNonce,
          authorityFingerprint: following.plan.authorityFingerprint,
          fenceHeadSha256: following.fenceHeadSha256,
          candidate: release ? { applicationManifestFingerprint: following.plan.candidate.applicationManifestFingerprint,
            releaseTreeFingerprint: following.plan.candidate.releaseTreeFingerprint,
            compatibilityFingerprint: following.plan.candidate.compatibilityFingerprint } : null,
          suppressedCandidate: release ? following.plan.suppressedCandidate : null,
          afterResource: release ? following.plan.afterResource : null }), 'plan on a pending document');
      }
      const head = headLinuxSuccessorEntry(...pendingParts);
      built.push(row);
      assert.deepEqual(head, encode(JSON.parse(parts()[0]).head));
    }
    assert.equal(nextLinuxSuccessorStep(...parts()), null);
    assert.equal(inspectLinuxSuccessorJournal(...parts()).removed, true);
    // Nothing can be planned once the service is removed.
    refuses(() => planLinuxSuccessorTransaction(...parts(), { operation: 'uninstall', transactionId: 'late',
      transactionNonce: 'e'.repeat(32), authorityFingerprint: hash('late'), candidate: null, suppressedCandidate: null,
      afterResource: null, fenceHeadSha256: hash('late fence') }), 'plan after removal');
    // The generator does not accept a head or commitment that the checker refuses.
    for (const changes of [{ headFingerprint: hash('wrong') }, { anchorFingerprint: hash('wrong') }]) {
      const wrong = input(entries.slice(0, 4), 0, changes);
      refuses(() => nextLinuxSuccessorStep(...wrong), 'wrong commitment');
      refuses(() => appendLinuxSuccessorEntry(...wrong, {}), 'wrong commitment');
      const pendingWrong = input(entries.slice(0, 4), 1, changes);
      refuses(() => headLinuxSuccessorEntry(...pendingWrong), 'wrong commitment');
    }
    // A defect is not a refusal: a reference error raised while a generator runs
    // is rethrown as itself, any other error becomes the module error.
    const raising = (error) => ({ get operation() { throw error; }, transactionId: 'defect', transactionNonce: 'd'.repeat(32),
      authorityFingerprint: hash('defect'), candidate: null, suppressedCandidate: null, afterResource: null,
      fenceHeadSha256: hash('defect fence') });
    assert.throws(() => planLinuxSuccessorTransaction(...input([]), raising(new ReferenceError('defect'))),
      (error) => error instanceof ReferenceError && error.message === 'defect');
    refuses(() => planLinuxSuccessorTransaction(...input([]), raising(new TypeError('not a defect'))), 'other errors are refusals');
    // The two planned hand-over heads of an update, with no entry pending. The
    // generator names the step a resuming controller must take first.
    if (entries[0].operation === 'update') {
      for (const [action, next] of [['publish-release', 'commit-floor'], ['stop-old', 'prove-quiescence']]) {
        const at = entries.findIndex((row) => row.operation === 'update' && row.action === action && row.substep === 'observed');
        const step = nextLinuxSuccessorStep(...input(entries.slice(0, at + 1)));
        assert.deepEqual([step.operation, step.action, step.substep, step.expected, step.ordinal],
          ['update', next, 'intent', null, entries[at].ordinal + 1]);
      }
    }
  }
  for (const scenario of ['r1', 'r2']) {
    const entries = history(anchor, false, fenceHeadSha256, scenario);
    assert.ok(entries.every(entry => isHex64(entry.fenceHeadSha256)));
    assert.equal(new Set(entries.map(entry => entry.fenceHeadSha256)).size, entries.length);
    const action = scenario === 'r1' ? 'publish-release' : 'stop-old';
    const end = entries.findIndex(entry => entry.operation === 'update' && entry.action === action && entry.substep === 'observed');
    if (end < 0) throw new Error(`fixture: missing ${scenario} checkpoint prefix`);
    const full = input(entries);
    const checkpoint = input(entries.slice(0, end + 1));
    const fullEntries = JSON.parse(full[0]).entries;
    const prefixEntries = JSON.parse(checkpoint[0]).entries;
    assert.deepEqual(encode(prefixEntries), encode(fullEntries.slice(0, prefixEntries.length)));
    documents[`${scenario}Full`] = full;
    documents[scenario] = checkpoint;
  }
  const reboot = structuredClone(anchor);
  reboot.boot = reboot.snapshot.bootId = 'abcd1234-0000-0000-0000-0123456789ab';
  assert.throws(() => inspect([], 0, { anchorFingerprint: fingerprint(reboot) }, reboot), invalid);
  for (const change of [s => s.journalEntries.pop(), s => s.history.entries.splice(1, 1),
    s => { s.records.journalHead.value.sequence--; }, s => { s.records.references.value.current.artifacts[0].layoutSha256 = hash('wrong'); }]) {
    const changed = structuredClone(anchor);
    change(changed.snapshot);
    assert.throws(() => inspect([], 0, { anchorFingerprint: fingerprint(changed) }, changed), invalid);
  }
  for (const pair of Object.values(documents)) assert.deepEqual(JSON.parse(pair[0]).anchor.snapshot, snapshot);
  return Object.freeze(documents);
}
