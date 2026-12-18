import assert from 'node:assert/strict';
import { canonicalJsonBytes, canonicalJsonHash as hash } from '../../shared/strict-json.js';
import {
  buildServiceArtifactBinding, buildServiceCandidateProof, buildServiceFinalProof, serviceJournalHeadFingerprint,
  buildServiceManifest, buildServiceOldProof, buildServiceResourceProof, buildServiceTombstone, buildServiceStartupProof,
  validateLinuxPackageJournalPrefix, validateServiceTransaction,
} from '../../shared/service-lifecycle-envelope.js';
import { inspectLinuxSuccessorJournal } from '../linux-successor-journal.mjs';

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

function history(anchor, direct) {
  const { records, journalEntries } = anchor.snapshot;
  const first = journalEntries.at(-1).value;
  const scope = { serviceKey: first.serviceKey, component: 'daemon', platform: 'linux', architecture: 'x64' };
  const original = records.references.value.current.artifacts[0];
  const directoryIdentity = { ...original.directoryIdentity, inode: '904' };
  const next = buildServiceArtifactBinding({ artifactKind: 'application', rootKind: 'releases',
    artifactFingerprint: hash('archive B'), manifestFingerprint: hash('manifest B'), treeFingerprint: hash('tree B'),
    directoryIdentity, directoryIdentityFingerprint: hash(directoryIdentity) }, 'linux');
  const slot = (tx, binding) => ({ generation: tx.serviceGeneration, transactionId: tx.transactionId,
    transactionNonce: tx.transactionNonce, bindingFingerprint: binding.bindingFingerprint });
  const references = { current: slot(first, original), previous: null, provisional: null };
  const entries = [];
  let manifest = records.manifest.value, resource = records.resource.value;
  let startup = records.startup.value, older = null, reservation;
  let last = first.final, floor = 15, tombstoneFingerprint = null;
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
    const plan = { old, candidate, final: last, beforeResource, afterResource,
      suppressedOld: operation === 'rollback' ? hash('trial B') : trialA,
      suppressedCandidate: removing ? null : operation === 'update' ? hash('trial B') : trialA,
      authorityFingerprint: hash(['authority', index]) };
    let ordinal = 0;
    const anchorFingerprint = fingerprint(anchor);
    function append(action, substep, evidence = null) {
      const entry = { schemaVersion: 4, kind: 'service-lifecycle-transaction', profile: 'linux-daemon-successor-v1',
        serviceKey: first.serviceKey, ...identity, anchorFingerprint, plan, ordinal: ordinal++, action, substep, evidence,
        floor, references: structuredClone(references), tombstoneFingerprint,
        previousJournalFingerprint: (entries.at(-1) ?? first).transactionFingerprint };
      entries.push({ ...entry, transactionFingerprint: hash(entry) });
      return hash(entry);
    }
    const actions = removing ? [...stop, ...remove, ...(direct ? [] : previous), ...retire]
      : operation === 'update' ? [...releaseActions, ...stop, ...trial, ...activate]
        : ['verify-publications', ...stop, ...trial, ...previous, ...activate];
    const transaction = append('prepared', 'none');
    const start = { startBoundaryMs: serviceGeneration * 10000, processEpochFingerprint: hash(['epoch', serviceGeneration]) };
    for (const action of actions) {
      const intent = append(action, 'intent');
      append(action, 'action');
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

export function exerciseSuccessorJournal(snapshot, candidate) {
  const anchor = { machine: 'b'.repeat(32), boot: snapshot.bootId, collector: snapshot.actor.codeSha256,
    physicalFingerprint: hash('G1 external observations'), snapshot,
    installation: { serviceKey: candidate.subjects.serviceKey, roles: candidate.subjects.roles,
      configuration: candidate.subjects.configuration, treeFingerprint: candidate.release.treeFingerprint,
      templateSha256: candidate.template.staged.sha256 } };
  const anchorFingerprint = fingerprint(anchor);
  const origin = snapshot.records.journalHead.value;
  function inspect(entries, pending = 0, changes = {}, originData = anchor) {
    const count = entries.length - pending;
    const tail = entries[count - 1];
    const head = tail ? { ...origin, serviceGeneration: tail.serviceGeneration,
      transactionId: tail.transactionId, transactionNonce: tail.transactionNonce, sequence: origin.sequence + count,
      transactionFingerprint: tail.transactionFingerprint, previousJournalFingerprint: tail.previousJournalFingerprint } : origin;
    if (tail) head.headFingerprint = serviceJournalHeadFingerprint(head);
    const pins = { anchorFingerprint, headFingerprint: head.headFingerprint,
      pendingFingerprint: pending ? entries.at(-1).transactionFingerprint : null, ...changes };
    return inspectLinuxSuccessorJournal(encode({ anchor: originData, entries, head }), encode(pins));
  }
  for (const direct of [false, true]) {
    const entries = history(anchor, direct);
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
    };
    invalidTail(0, row => { row.transactionNonce = origin.transactionNonce; });
    invalidTail(0, row => { row.transactionId = 'bad:id'; });
    invalidTail(0, row => { row.plan.suppressedOld = hash('substitute'); });
    invalidTail(0, row => { row.anchorFingerprint = hash('other anchor'); });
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
}
