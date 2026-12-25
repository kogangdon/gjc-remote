import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { chmod, link, mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { registerHooks } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { canonicalJsonBytes, canonicalJsonHash, utf8Compare } from '../../shared/strict-json.js';
import {
  SERVICE_STORE_NAMESPACES, buildServiceStoreRegistration, buildServiceStoreRegistrationIncarnation,
  buildServiceFloorHistoryIntent, buildServiceFloorHistoryState, buildServiceFloorWitness,
  buildServiceJournalHead, buildServiceSequenceFloor, buildServiceStartupProof, buildServiceStatusReceipt,
} from '../../shared/service-lifecycle-envelope.js';
import { FIRST_INSTALL_FIXED } from '../linux-first-install-stage.mjs';
import { statusPins } from '../prepare-linux-v3-status.mjs';
import { exerciseSuccessorJournal, successorJournalFloorInput } from '../test-fixtures/linux-successor-journal.mjs';
import { firstInstallReportFixture, floorHistory } from '../../native-control/test-fixtures/successor-floor.mjs';
import { createSuccessorEvidenceFenceProvider, exerciseSuccessorEvidence } from '../test-fixtures/linux-successor-evidence.mjs';
import { inspectLinuxSuccessorRecoveryBoundary } from '../../native-control/src/service-linux-successor-recovery.js';
import { collectLinuxSuccessorAnchor } from '../collect-linux-successor-anchor.mjs';

// Controlled OFFLINE JOIN tests. Only candidate inspection is a data-only double;
// real public/shared/exact-stop validators and bounded filesystem reads execute.
// This does not qualify signatures, a candidate closure, OS authentication or any
// guest effect. No service, provider, process, signal or credential APIs are used.
const subjectUrl = new URL('../linux-first-install-reports.mjs?controlled-report-tests', import.meta.url);
const stageUrl = new URL('../linux-first-install-stage.mjs', import.meta.url).href;
const hook = registerHooks({
  resolve(specifier, context, next) {
    if (context.parentURL === subjectUrl.href && specifier === './linux-first-install-stage.mjs') {
      return { shortCircuit: true, url: `data:text/javascript,${encodeURIComponent(`
        import { readFile } from 'node:fs/promises';
        import { join } from 'node:path';
        export { FIRST_INSTALL_FIXED } from ${JSON.stringify(stageUrl)};
        export async function inspectFirstInstallCandidate({candidate}) {
          const value = JSON.parse(await readFile(join(candidate, 'inspected-double.json'), 'utf8'));
          if (value.marker !== 'controlled-offline-inspection-double' || value.refuse) throw Error('inspection refused');
          return value.candidate;
        }
      `)}` };
    }
    return next(specifier, context);
  },
});
let verifyFirstInstallReports, FIRST_INSTALL_REPORT_FILES;
try { ({ verifyFirstInstallReports, FIRST_INSTALL_REPORT_FILES } = await import(subjectUrl.href)); }
finally { hook.deregister(); }
const linux = { skip: process.platform !== 'linux' || process.getuid?.() === 0 ? 'requires nonroot Linux private-file semantics' : false };
const G = FIRST_INSTALL_FIXED.generationPath, CONTROL = '/var/lib/gjc-remote/service-control';
const RELEASE = `/opt/gjc-remote/releases/${FIRST_INSTALL_FIXED.archiveSha256}`;
const optDirectories = ['/opt', '/opt/gjc-first-install', '/opt/gjc-remote', '/opt/gjc-remote/.staging', '/opt/gjc-remote/releases', RELEASE];
const hash = (value) => createHash('sha256').update(value).digest('hex');
const jsonHash = (value) => canonicalJsonHash(value, { maxDepth: 64, maxNodes: 2_000_000 });
const bytes = (value) => canonicalJsonBytes(value, { maxDepth: 64, maxNodes: 2_000_000 });
const ns = (seconds) => String(BigInt(seconds) * 1_000_000_000n);
const clone = structuredClone;
const sec = '1'.repeat(64);
const identity = (inode, profile = 'service-control-directory', owner = 'uid:1000') => ({
  profile, kind: 'linux-service-object-v1', device: '1', inode: String(inode), mode: 0o40770, owner, securitySha256: sec,
});
const facts = (content, inode, mode = 0o100660) => ({ kind: 'linux-file-v1', device: '1', inode: String(inode), size: content.length,
  sha256: hash(content), mode, owner: 'uid:1000', securitySha256: sec });
const record = (path, value, inode) => ({ path, value, facts: facts(bytes(value), inode) });

async function fixture(t, options = {}) {
  return firstInstallReportFixture(t, options);
}

function checkRecoveryBoundary(point, evidence, fixture) {
  const name = point.toLowerCase();
  const [document, retained] = evidence.documents[name];
  const { records, headSha256 } = evidence.fenceRecordsByScenario[`${name}Checkpoint`];
  const { anchor, head, entries } = JSON.parse(document);
  const marker = records.find(record => record.kind === 'checkpoint');
  const last = entries.at(-1);
  const original = { ...marker.transaction, anchorFingerprint: last.anchorFingerprint, stopPoint: point };
  const request = { schemaVersion: 1, target: { component: 'daemon', hostId: 'gjc-first-install-daemon' },
    roles: anchor.installation.roles, acceptServiceDisruption: true,
    expected: { transactionId: last.transactionId, journalFingerprint: last.transactionFingerprint } };
  const control = { head: { bytes: canonicalJsonBytes(head) }, pending: null,
    entries: [...anchor.snapshot.journalEntries.map(row => row.value), ...entries].map((value, i) =>
      ({ sequence: i + 1, bytes: canonicalJsonBytes(value) })) };
  const checkpoint = { point, journal: { document, retained }, fenceHeadSha256: marker.fenceHeadSha256,
    predecessor: marker.predecessor };
  const snapshot = fixture.documents['protected-running.json'].before;
  const g1 = collectLinuxSuccessorAnchor({
    expected: { machineId: 'b'.repeat(32), bootId: snapshot.bootId, collectorSha256: snapshot.actor.codeSha256,
      startupWitnessSha256: canonicalJsonHash(fixture.documents['startup-witness.json']) },
    snapshotBytes: canonicalJsonBytes(snapshot, { maxBytes: 16 << 20, maxDepth: 48, maxNodes: 500000 }),
    startupWitnessBytes: canonicalJsonBytes(fixture.documents['startup-witness.json']),
    sampleBytes: canonicalJsonBytes(records[0]), excerptBytes: canonicalJsonBytes(records[1]),
    g1Clock: { monotonicNs: records[2].monotonicNs, boottimeNs: records[2].boottimeNs,
      monotonicAfterNs: records[2].monotonicAfterNs },
  });
  const input = { machine: anchor.machine, boot: anchor.boot, sampler: records[0].sampler, checkpoint,
    verifiedG1MarkerSha256: g1.proposedG1RecordSha256,
    originalDelegationBytes: canonicalJsonBytes(original), requestBytes: canonicalJsonBytes(request),
    control, records, headSha256 };
  const result = inspectLinuxSuccessorRecoveryBoundary(input);
  assert.equal(result.scope, 'checkpoint-only');
  assert.equal(result.writes, 0);
  assert.equal(result.next.action, point === 'R1' ? 'commit-floor' : 'prove-quiescence');
  assert.equal(result.next.substep, 'intent');
  const wrongPoint = point === 'R1' ? 'R2' : 'R1';
  let accessed = false;
  const accessor = { ...input, get requestBytes() { accessed = true; return input.requestBytes; } };
  assert.throws(() => inspectLinuxSuccessorRecoveryBoundary(accessor), { code: 'SERVICE_PENDING', writes: 0 });
  assert.equal(accessed, false);
  for (const change of [
    { verifiedG1MarkerSha256: '0'.repeat(64) },
    { originalDelegationBytes: canonicalJsonBytes({ ...original, stopPoint: 'none' }) },
    { originalDelegationBytes: canonicalJsonBytes({ ...original, stopPoint: wrongPoint }) },
    { originalDelegationBytes: canonicalJsonBytes({ ...original, extra: true }) },
    { requestBytes: canonicalJsonBytes({ ...request, acceptServiceDisruption: false }) },
    { requestBytes: canonicalJsonBytes({ ...request, expected: { ...request.expected, journalFingerprint: head.headFingerprint } }) },
    { checkpoint: { ...checkpoint, point: wrongPoint } },
    { control: { ...control, pending: control.entries.at(-1) } },
    { control: { ...control, entries: control.entries.slice(1) } },
    { control: { ...control, entries: [{ sequence: 1, bytes: control.entries[1].bytes }, ...control.entries.slice(1)] } },
    { control: { ...control, head: { bytes: retained } } },
    { machine: 'a'.repeat(32) }, { boot: 'abcd1234-0000-0000-0000-0123456789ab' },
    { sampler: { ...input.sampler, pid: input.sampler.pid + 1 } }, { headSha256: '0'.repeat(64) },
  ]) {
    assert.throws(() => inspectLinuxSuccessorRecoveryBoundary({ ...input, ...change }),
      { code: 'SERVICE_PENDING', writes: 0, ambiguous: false });
  }
}

for (const createEnablementDirectory of [false, true]) {
  test(`successor sampled evidence requires a complete ${createEnablementDirectory ? 38 : 35}-entry installation and socket binding`, async t => {
    const f = await fixture(t, { createEnablementDirectory });
    const reserve = successorJournalFloorInput(f.documents['protected-running.json'].before, f.candidate, 'reserve');
    const commit = successorJournalFloorInput(f.documents['protected-running.json'].before, f.candidate, 'commit');
    assert.ok(Buffer.isBuffer(reserve.documentBytes) && Buffer.isBuffer(reserve.retainedBytes));
    assert.ok(Buffer.isBuffer(commit.documentBytes) && Buffer.isBuffer(commit.retainedBytes));
    const fenceProvider = createSuccessorEvidenceFenceProvider();
    const journal = exerciseSuccessorJournal(f.documents['protected-running.json'].before, f.candidate,
      { fenceHeadSha256: fenceProvider.fenceHeadSha256 });
    const evidence = fenceProvider.finish(journal);
    assert.deepEqual(exerciseSuccessorEvidence(evidence), { accepted: 12, rejected: 37 });
    checkRecoveryBoundary('R1', evidence, f);
    checkRecoveryBoundary('R2', evidence, f);
    const stepSample = (records, action, substep) => {
      const fence = records.find(record => record.kind === 'step-fence' &&
        record.nextEntryPosition.action === action && record.nextEntryPosition.substep === substep);
      assert.ok(fence);
      return records[records.indexOf(fence) - 2];
    };
    const full = evidence.fenceRecordsByScenario.full.records;
    const oldLink = stepSample(full, 'unlink-enable', 'intent');
    const unlinked = stepSample(full, 'unlink-enable', 'action');
    const unlinkedObserved = stepSample(full, 'unlink-enable', 'observed');
    assert.ok(oldLink.objects.enablementLink);
    assert.deepEqual(unlinked.objects.enablementLink, oldLink.objects.enablementLink);
    assert.equal(unlinkedObserved.objects.enablementLink, null);
    const restartIntent = stepSample(full, 'arm-restart', 'intent');
    const restartAction = stepSample(full, 'arm-restart', 'action');
    const restartObserved = stepSample(full, 'arm-restart', 'observed');
    assert.deepEqual(restartIntent.objects.dropin, restartAction.objects.dropin);
    assert.notDeepEqual(restartAction.objects.dropin, restartObserved.objects.dropin);
    assert.equal(restartAction.manager.Restart, 'no');
    assert.equal(restartAction.manager.NeedDaemonReload, 'no');
    assert.equal(restartObserved.manager.NeedDaemonReload, 'yes');
    const reloadIntent = stepSample(full, 'reload-restart', 'intent');
    const reloaded = stepSample(full, 'reload-restart', 'action');
    const reloadedObserved = stepSample(full, 'reload-restart', 'observed');
    assert.equal(reloadIntent.manager.Restart, 'no');
    assert.equal(reloadIntent.manager.NeedDaemonReload, 'yes');
    assert.equal(reloaded.manager.Restart, 'no');
    assert.equal(reloaded.manager.NeedDaemonReload, 'yes');
    assert.equal(reloadedObserved.manager.Restart, 'on-failure');
    assert.equal(reloadedObserved.manager.NeedDaemonReload, 'no');
    const enableIntent = stepSample(full, 'enable', 'intent');
    const enabled = stepSample(full, 'enable', 'action');
    const enabledObserved = stepSample(full, 'enable', 'observed');
    assert.equal(enableIntent.objects.enablementLink, null);
    assert.equal(enabled.objects.enablementLink, null);
    assert.ok(enabledObserved.objects.enablementLink);
    const direct = evidence.fenceRecordsByScenario.direct.records;
    const beforeRemoval = stepSample(direct, 'remove-dropin', 'intent');
    const removed = stepSample(direct, 'remove-dropin', 'action');
    const removedObserved = stepSample(direct, 'remove-dropin', 'observed');
    assert.ok(beforeRemoval.objects.dropin);
    assert.deepEqual(removed.objects.dropin, beforeRemoval.objects.dropin);
    assert.equal(removedObserved.objects.dropin, null);
    // The stopped unit is unloaded: the template's settings show at once.
    assert.equal(removed.manager.NeedDaemonReload, 'no');
    assert.equal(removed.manager.Restart, 'no');
    assert.equal(removedObserved.manager.NeedDaemonReload, 'no');
    assert.equal(removedObserved.manager.Restart, 'on-failure');
  });
}

test('schema 4 successor entries bind unique physical fence heads without changing G1', async t => {
  const f = await fixture(t);
  const fenceProvider = createSuccessorEvidenceFenceProvider();
  const documents = exerciseSuccessorJournal(f.documents['protected-running.json'].before, f.candidate,
    { fenceHeadSha256: fenceProvider.fenceHeadSha256 });
  const { anchor, entries } = JSON.parse(documents.full[0]);
  assert.deepEqual(anchor.snapshot, f.documents['protected-running.json'].before);
  assert.ok(entries.length > 0);
  assert.ok(entries.every(entry => /^[0-9a-f]{64}$/.test(entry.fenceHeadSha256)));
  assert.equal(new Set(entries.map(entry => entry.fenceHeadSha256)).size, entries.length);
  assert.equal(entries[0].action, 'prepared');
  assert.equal(entries.at(-1).action, 'committed');
});

test('V3 status binds the final journal head and two distinct manager projections', async t => {
  const { candidate, journal } = await fixture(t);
  const head = journal.at(-1);
  const reviewed = {
    generation: candidate.commitmentSha256, copySha256: candidate.copySha256, sourceCommit: candidate.sourceCommit,
    machine: '1'.repeat(32), boot: 'abcdecab-1234-5678-1234-567890abcdef', invocation: '2'.repeat(32),
    pid: 42001, conditionTime: 100, assertTime: 101, head: head.transactionFingerprint,
    manifest: head.final.manifestFingerprint, resource: head.final.resourceProof,
    platformResource: head.transition.expectedAfterResourceFingerprint,
  };
  candidate.tree.system.push({ kind: 'file', path: 'usr/bin/busctl', sha256: hash('busctl') });
  candidate.tree.controller.push({ kind: 'file', path: 'native-control/build/Release/service-status-bridge.node', sha256: hash('bridge') });
  candidate.policies = { canonicalPolicy: { sha256: hash('canonical') }, privatePolicy: { sha256: hash('private') } };
  const template = await readFile(new URL('../../native-control/test-fixtures/service-linux-v3-status.template.mjs', import.meta.url), 'utf8');
  const source = template
    .replace("'./service-linux.js'", JSON.stringify(new URL('../../native-control/src/service-linux.js', import.meta.url).href))
    .replace("'../../shared/strict-json.js'", JSON.stringify(new URL('../../shared/strict-json.js', import.meta.url).href));
  const manager = { User: 'gjc-daemon', InvocationID: reviewed.invocation, LoadState: 'loaded', UnitFileState: 'enabled',
    ConditionResult: 'yes', AssertResult: 'yes', Conditions: '[unprintable]', Asserts: '[unprintable]' };
  const running = { ...manager, MainPID: '42001', ActiveState: 'active', SubState: 'running', UID: '997',
    ControlGroup: `/system.slice/gjc-remote-daemon@${head.serviceKey}.service` };
  const stopped = { ...manager, MainPID: '0', ActiveState: 'inactive', SubState: 'dead', UID: '[not set]', ControlGroup: '' };
  for (const [mode, expected, other] of [['running', running, stopped], ['stopped', stopped, running]]) {
    const pins = statusPins(candidate, reviewed, head, mode);
    const code = `const pins = Object.freeze(${canonicalJsonBytes(pins)});\n${source}`;
    const { matchesRunningProjection: matches } = await import(`data:text/javascript,${encodeURIComponent(code)}`);
    const boot = `linux:${reviewed.boot}`;
    assert.equal(matches(head, boot, expected), true);
    assert.equal(matches(head, boot, other), false);
    assert.equal(matches(head, 'linux:another-boot', expected), false);
    for (const change of [{ InvocationID: '3'.repeat(32) }, { UID: other.UID }, { ControlGroup: other.ControlGroup },
      { MainPID: '42002' }, { ConditionResult: 'no' }, { Asserts: '' }]) {
      assert.equal(matches(head, boot, { ...expected, ...change }), false);
    }
    for (const change of [{ schemaVersion: 2 }, { evidenceProfile: 'linux-package-v2' }, { phase: 'prepared' },
      { transactionFingerprint: journal[0].transactionFingerprint }, { final: { ...head.final, resourceProof: hash('wrong') } },
      { transition: { ...head.transition, expectedAfterResourceFingerprint: hash('other platform') } }]) {
      assert.equal(matches({ ...head, ...change }, boot, expected), false);
    }
  }
  for (const change of [{ head: journal[0].transactionFingerprint }, { generation: hash('other') }, { copySha256: hash('other') },
    { invocation: '0'.repeat(32) }, { pid: 1 }, { pid: 0x80000000 }, { conditionTime: 0 }, { assertTime: -1 },
    { root: '/tmp' }, { manifest: hash('other') }, { resource: hash('other') }, { platformResource: hash('other') }]) {
    assert.throws(() => statusPins(candidate, { ...reviewed, ...change }, head, 'running'));
  }
  assert.throws(() => statusPins(candidate, reviewed, head, 'automatic'));
  assert.throws(() => statusPins(candidate, reviewed, journal[0], 'running'));
});

async function assertBlockedJoin(value) {
  const result = await verifyFirstInstallReports(value.input());
  assert.equal(result.status, 'BLOCKED');
  assert.equal(result.evidenceProfile, null);
  assert.ok(result.issues.some((issue) => issue.artifact === 'report-join'));
}

for (const [name, options] of [
  ['V1 journal and application under V3 report labels', { legacyJournal: true, legacyApplication: true }],
  ['V1 journal under V3 application', { legacyJournal: true }],
  ['V1 application under V3 journal', { legacyApplication: true }],
  ['re-linked tombstone between trial and startup', { illegalPhase: 'tombstoned' }],
  ['re-linked reference release between trial and startup', { illegalPhase: 'references-released' }],
  ['reservation bound to sequence-reserved instead of prepared', { reserveTransaction: 1 }],
  ['commit bound to prepared instead of sequence-reserved', { commitTransaction: 0 }],
  ['different reservation in publication intent', { intentOverrides: { floorFingerprint: hash('another reservation') } }],
  ['different physical layout in application', { applicationOverrides: { layoutSha256: hash('different layout') } }],
  ['different publication settlement in application', { applicationOverrides: { settlementFingerprint: hash('another observation') } }],
]) {
  test(`V3 JOIN refuses ${name} despite internally rehashed records`, linux, async (t) => {
    await assertBlockedJoin(await fixture(t, options));
  });
}

test('V3 refuses a matching publication pair from a different reservation history even after rehashing settlement and commit', linux, async (t) => {
  const value = await fixture(t, { spliceHistory: true });
  const { history, records } = value.documents['protected-running.json'].before;
  const [prepared, reserved, intent, observed] = value.journal;
  assert.equal(history.entries[1].intent.value.transactionFingerprint, prepared.transactionFingerprint);
  assert.equal(history.entries[2].intent.value.transactionFingerprint, reserved.transactionFingerprint);
  assert.deepEqual(intent.publicationEvidence, observed.publicationEvidence);
  assert.notEqual(observed.publicationEvidence.floorFingerprint, history.entries[1].intent.value.intendedFloor.floorFingerprint);
  const application = records.references.value.current.artifacts[0];
  assert.equal(application.settlementFingerprint, observed.transactionFingerprint);
  assert.equal(records.applicationFloor.value.committedPublicationFingerprint, application.bindingFingerprint);
  await assertBlockedJoin(value);
});

function replaceCommitIntent(entry, changes) {
  const intent = buildServiceFloorHistoryIntent({ ...entry.intent.value, ...changes });
  entry.intent = record(entry.intent.path, intent, entry.intent.facts.inode);
  const state = buildServiceFloorHistoryState({ ...entry.state.value, intentFingerprint: intent.intentFingerprint });
  entry.state = record(entry.state.path, state, entry.state.facts.inode);
}

for (const [name, mutate] of [
  ['missing history', (snapshot) => { delete snapshot.history; }],
  ['missing incarnation', ({ records }) => { delete records.incarnation; }],
  ['stale registration file', ({ records }) => { records.registration.facts.inode = '989'; }],
  ['unrelated CONTROL root', (snapshot) => { snapshot.controlRootIdentity = identity(990); }],
  ['wrong history root', ({ history }) => { history.identity = identity(991); }],
  ['missing reserve intent', ({ history }) => { delete history.entries[1].intent; }],
  ['missing commit state', ({ history }) => { delete history.entries[2].state; }],
  ['extra transition', ({ history }) => { history.entries.push(clone(history.entries[2])); }],
  ['swapped revisions', ({ history }) => { history.entries.reverse(); }],
  ['revision gap', ({ history }) => { history.entries.splice(1, 1); }],
  ['release sequence as revision', ({ history }) => { history.entries[2].path = history.entries[2].path.replace('02-commit', '15-commit'); }],
  ['wrong intent path', ({ history }) => { history.entries[1].intent.path = history.entries[2].intent.path; }],
  ['wrong directory owner', ({ history }) => { history.entries[0].identity.owner = 'uid:0'; }],
  ['wrong file owner', ({ history }) => { history.entries[1].state.facts.owner = 'uid:0'; }],
  ['non-control file mode', ({ history }) => { history.entries[2].intent.facts.mode = 0o100666; }],
  ['aliased state file', ({ history }) => { history.entries[1].state.facts.inode = history.entries[0].state.facts.inode; }],
  ['altered witness facts', ({ records }) => { records.applicationWitness.facts.securitySha256 = hash('different ACL'); }],
  ['stale commit predecessor facts', ({ history }) => {
    const entry = history.entries[2];
    replaceCommitIntent(entry, { previousFloorFileFacts: { ...entry.intent.value.previousFloorFileFacts, inode: '992' } });
  }],
  ['wrong previous witness', ({ history }) => {
    replaceCommitIntent(history.entries[2], { previousWitnessFingerprint: history.entries[0].state.value.witnessFingerprint });
  }],
  ['wrong bootstrap witness digest', ({ history }) => {
    const entry = history.entries[0], sha256 = hash('not the bootstrap witness');
    const state = buildServiceFloorHistoryState({ ...entry.state.value, witnessRecordSha256: sha256,
      witnessFileFacts: { ...entry.state.value.witnessFileFacts, sha256 } });
    entry.state = record(entry.state.path, state, entry.state.facts.inode);
  }],
]) {
  test(`V3 refuses ${name} even when all four snapshots and external commitments agree`, linux, async (t) => {
    const value = await fixture(t);
    for (const name of ['protected-running.json', 'protected-stopped.json']) {
      for (const side of ['before', 'after']) mutate(value.documents[name][side]);
    }
    await value.save(); await assertBlockedJoin(value);
  });
}

for (const sides of [['after'], ['before', 'after']]) {
  test(`V3 rejects a changed history file identity at stopped ${sides.join(' and ')}`, linux, async (t) => {
    const value = await fixture(t);
    for (const side of sides) value.documents['protected-stopped.json'][side].history.entries[1].intent.facts.inode = '996';
    await value.save(); await assertBlockedJoin(value);
  });
}

for (const [name, mutate] of [
  ['unknown controller proof', ({ candidate }) => { delete candidate.evidenceProfile; }],
  ['V2 controller proof', ({ candidate }) => { candidate.evidenceProfile = 'linux-package-v2'; }],
  ['V2 external binding', ({ binding }) => { binding.schemaVersion = 2; binding.evidenceProfile = 'linux-package-v2'; }],
  ['V2 bracket with relabeled profile', ({ documents }) => { documents['protected-running.json'].schemaVersion = 2; }],
  ['V2 bracket profile under schema 3', ({ documents }) => { documents['protected-stopped.json'].evidenceProfile = 'linux-package-v2'; }],
  ['legacy controller proof', ({ candidate }) => { candidate.evidenceProfile = 'linux-package-v1'; }],
  ['legacy external binding', ({ binding }) => { binding.schemaVersion = 1; delete binding.evidenceProfile; }],
  ['other external profile', ({ binding }) => { binding.evidenceProfile = 'linux-package-v1'; }],
  ['legacy protected bracket', ({ documents }) => {
    documents['protected-stopped.json'].schemaVersion = 1;
    delete documents['protected-stopped.json'].evidenceProfile;
  }],
  ['other protected profile', ({ documents }) => { documents['protected-running.json'].evidenceProfile = 'linux-package-v1'; }],
]) {
  test(`V3 publication cannot substitute for ${name}`, linux, async (t) => {
    const value = await fixture(t); mutate(value); await value.save();
    await assertBlockedJoin(value);
  });
}

for (const [name, mutate] of [
  ['missing exit PID', (manager) => { delete manager.ExecMainPID; }],
  ['DWAIT PID instead of original PID', (manager) => { manager.ExecMainPID = '27131'; }],
  ['missing invocation', (manager) => { delete manager.InvocationID; }],
  ['empty invocation', (manager) => { manager.InvocationID = ''; }],
  ['replacement invocation', (manager) => { manager.InvocationID = 'f'.repeat(32); }],
  ['numeric UID', (manager, original) => { manager.UID = String(original.owner.uid); }],
  ['retained cgroup', (manager, original) => { manager.ControlGroup = original.cgroup; }],
  ['intermediate restart', (manager) => { manager.NRestarts = '1'; }],
]) {
  test(`V3 JOIN refuses ${name} in a single intermediate stopped sample`, linux, async (t) => {
    const value = await fixture(t);
    mutate(value.documents['exact-stop-observation.json'].samples[16].manager, value.documents['exact-stop.json'].original);
    await value.save(); await assertBlockedJoin(value);
  });
}

for (const networkProfile of ['systemd-private', 'guest-loopback']) {
  const privateNetwork = networkProfile === 'systemd-private';
  const otherProfile = privateNetwork ? 'guest-loopback' : 'systemd-private';
  test(`${networkProfile} complete JOIN is byte-consistent but never authenticated/approved or dispatched`, linux, async (t) => {
    const value = await fixture(t, { networkProfile, daemonPid: privateNetwork ? 42001 : 53007 });
    const result = await verifyFirstInstallReports(value.input());
    assert.equal(result.status, 'CONSISTENT', JSON.stringify(result.issues));
    assert.equal(result.schemaVersion, 3); assert.equal(result.evidenceProfile, 'linux-package-v3');
    assert.equal(result.scope, 'offline-byte-consistency'); assert.equal(result.externalBindingAuthenticated, false);
    assert.equal(result.approval, 'not-granted'); assert.equal(result.rootDispatch, false); assert.equal(result.stopDispatch, false);
    assert.deepEqual(result.effects, { productWrites: 23, adminSignalAttempts: 1, adminDelivery: 'delivered' });
  });

  test(`${networkProfile} refuses template from the other profile`, linux, async (t) => {
    const value = await fixture(t, { networkProfile });
    value.candidate.template.networkProfile = otherProfile;
    await value.save(); await assertBlockedJoin(value);
  });

  for (const [name, mutate] of [
    ['profile substitution', (net) => { net.networkProfile = otherProfile; }],
    ['mounted path', (net) => { net.path = '/run/gjc-first-install/netns'; }],
    ['malformed guest baseline', (net) => { net.guestIdentity.inode = '0'; }],
    ['wrong guest relationship', (net) => { net.guestIdentity = privateNetwork ? net.identity : { device: '4', inode: '206' }; }],
    ['wrong original namespace', (net) => { net.identity.inode = '206'; if (!privateNetwork) net.guestIdentity = net.identity; }],
    ['invalid interfaces', (net) => { net.interfaces = privateNetwork ? ['lo', 'eth0'] : ['lo']; }],
    ['invalid external routes', (net) => { net.externalRoutes = privateNetwork ? ['default'] : []; }],
  ]) {
    test(`${networkProfile} refuses ${name} even when both snapshots agree`, linux, async (t) => {
      const value = await fixture(t, { networkProfile });
      for (const snapshot of value.documents['retained-dependencies.json'].snapshots) mutate(snapshot.namespace);
      await value.save(); await assertBlockedJoin(value);
    });
  }

  for (const [name, mutateStartup] of [
    ['alternate registry port', (startup) => {
      for (const receipt of [startup.applicationWitness, startup.preEnableWitness]) {
        receipt.clientSocket.remotePort = receipt.peerSocket.localPort = 13792;
      }
    }],
    ['other loopback address', (startup) => {
      for (const receipt of [startup.applicationWitness, startup.preEnableWitness]) {
        receipt.clientSocket.remoteAddress = receipt.peerSocket.localAddress = '127.0.0.2';
      }
    }],
    ['pre-enable peer socket replacement', (startup) => { startup.preEnableWitness.peerSocket.inode = '779'; }],
    ['peer namespace drift', (startup) => { startup.applicationWitness.peer.netns = { device: '4', inode: '206' }; }],
    ['daemon namespace drift', (startup) => { startup.applicationWitness.daemon.netns = { device: '4', inode: '206' }; }],
    ['peer boot drift', (startup) => { startup.applicationWitness.peer.bootId = 'linux:ffffffff-ffff-ffff-ffff-ffffffffffff'; }],
  ]) {
    test(`${networkProfile} refuses ${name} even with a matching startup proof`, linux, async (t) => {
      await assertBlockedJoin(await fixture(t, { networkProfile, mutateStartup }));
    });
  }
}

test('unsupported profile cannot use guest-loopback evidence', linux, async (t) => {
  await assertBlockedJoin(await fixture(t, { networkProfile: 'unknown' }));
});

test('private guest baseline cannot change across stop even if both observations differ from the service', linux, async (t) => {
  const value = await fixture(t);
  value.documents['retained-dependencies.json'].snapshots[1].namespace.guestIdentity.inode = '206';
  await value.save(); await assertBlockedJoin(value);
});

test('a matching digest does not allow a namespace mount alongside the candidate profile', linux, async (t) => {
  const value = await fixture(t);
  value.candidate.subjects.networkNamespace = '/run/gjc-first-install/netns';
  value.binding.subjectsSha256 = jsonHash(value.candidate.subjects);
  await value.save(); await assertBlockedJoin(value);
});

for (const [name, mutate] of [
  ['other launch profile', (launch) => { launch.profile = 'unreviewed'; }],
  ['install permit', (launch) => { launch.permitSha256 = hash('permit'); }],
  ['issuer', (launch) => { launch.issuer = 'external'; }],
  ['obsolete dispatcher', (launch) => { launch.hostDispatcherSha256 = hash('dispatcher'); }],
  ['obsolete bootstrap literal', (launch) => { launch.bootstrapLiteralSha256 = hash('bootstrap'); }],
  ['missing authorization', (launch) => { delete launch.operatorAuthorizationSha256; }],
  ['malformed authorization', (launch) => { launch.operatorAuthorizationSha256 = true; }],
  ['missing review', (launch) => { delete launch.independentReviewSha256; }],
  ['malformed review', (launch) => { launch.independentReviewSha256 = 'bad'; }],
  ['authorization as review', (launch) => { launch.independentReviewSha256 = launch.operatorAuthorizationSha256; }],
  ['copy as authorization', (launch) => { launch.operatorAuthorizationSha256 = launch.reviewedCopySha256; }],
  ['launcher as review', (launch) => { launch.independentReviewSha256 = launch.launcherSha256; }],
  ['substituted reviewed copy', (launch) => { launch.reviewedCopySha256 = hash('other copy'); }],
  ['substituted observed copy', (launch) => { launch.observedCopySha256 = hash('other copy'); }],
  ['matching but uninspected copies', (launch) => { launch.reviewedCopySha256 = launch.observedCopySha256 = hash('other copy'); }],
  ['copy as live assurance', (launch) => { launch.liveSystemAssuranceSha256 = launch.observedCopySha256; }],
  ['obsolete namespace mapping', (launch) => { launch.systemNamespaceMappingSha256 = hash('mapping'); }],
  ['missing independent assurance', (launch) => { delete launch.liveSystemAssuranceSha256; }],
  ['reference as live assurance', (launch) => { launch.liveSystemAssuranceSha256 = launch.referenceSha256; }],
  ['malformed assurance', (launch) => { launch.liveSystemAssuranceSha256 = 'A'.repeat(64); }],
  ['unprotected resolution', (launch) => { launch.liveSystemResolution = 'unprotected'; }],
  ['substituted profile', (launch) => { launch.osProfile = 'other-profile'; }],
  ['substituted reference', (launch) => { launch.referenceSha256 = hash('other reference'); }],
  ['substituted launcher', (launch) => { launch.launcherSha256 = hash('other launcher'); }],
  ['unknown candidate profile', (launch, closure) => { launch.osProfile = closure.osTrust.profile = 'other-profile'; }],
  ['candidate claims live verification', (_, closure) => { closure.osTrust.liveSystemVerified = true; }],
  ['candidate claims OS digest', (_, closure) => { closure.osTrust.liveSystemSha256 = hash('OS'); }],
  ['malformed reference', (launch, closure) => { launch.referenceSha256 = closure.osTrust.referenceSha256 = 'A'.repeat(64); }],
  ['malformed launcher', (launch, closure) => { launch.launcherSha256 = closure.launcher.sha256 = 'bad'; }],
  ['different launcher path', (_, closure) => { closure.launcher.path = 'other/install-linux.sh'; }],
  ['empty launcher', (_, closure) => { closure.launcher.byteLength = 0; }],
  ['non-numeric launcher length', (_, closure) => { closure.launcher.byteLength = '8'; }],
]) {
  test(`launch refuses ${name} even with matching observations and rehashed closure`, linux, async (t) => {
    const value = await fixture(t), { launch } = value.binding;
    mutate(launch, value.candidate.closure);
    value.binding.closureSha256 = jsonHash(value.candidate.closure);
    value.documents['commands.json'].launch = clone(launch);
    value.documents['installer-retirement.json'].launchSha256 = jsonHash(launch);
    await value.save();
    const result = await verifyFirstInstallReports(value.input());
    assert.equal(result.status, 'BLOCKED');
    assert.ok(result.issues.some((issue) => issue.artifact === 'binding'));
    assert.equal(result.approval, 'not-granted');
  });
}

for (const [name, mutate] of [
  ['daemon Bun', (peer, daemon) => { peer.executable = daemon.executable; peer.image = clone(daemon.image); }],
  ['another registry cgroup', (peer) => { peer.cgroup.path = '/sys/fs/cgroup/system.slice/other.service'; }],
  ['another path', (peer) => { peer.executable = '/usr/bin/node'; }],
  ['another digest', (peer) => { peer.image.sha256 = hash('other node'); }],
  ['another length', (peer) => { peer.image.size = '46'; }],
  ['another mode', (peer) => { peer.image.mode = 0o100755; }],
  ['another device', (peer) => { peer.image.device = '2'; }],
  ['another inode', (peer) => { peer.image.inode = '902'; }],
  ['another group', (peer) => { peer.image.gid = 1; }],
]) {
  test(`peer must match installed candidate Node despite consistent witnesses reporting ${name}`, linux, async (t) => {
    const value = await fixture(t, { mutatePeer: mutate });
    const result = await verifyFirstInstallReports(value.input());
    assert.equal(result.status, 'BLOCKED');
    assert.ok(result.issues.some((issue) => issue.artifact === 'report-join'));
  });
}

for (const [name, mutate] of [
  ...optDirectories.map((path) => [`management-owned ${path}`, (snapshot) => { snapshot.objects.find((item) => item.path === path).uid = 1000; }]),
  ['writable /opt', (snapshot) => { snapshot.objects.find((item) => item.path === '/opt').mode = 0o777; }],
  ...['/opt/gjc-first-install', G, `${G}/controller`].map((path) =>
    [`inaccessible ${path}`, (snapshot) => { snapshot.objects.find((item) => item.path === path).mode = 0o700; }]),
  ['group-writable staging', (snapshot) => { snapshot.objects.find((item) => item.path === '/opt/gjc-remote/.staging').mode = 0o770; }],
  ['inaccessible staging', (snapshot) => { snapshot.objects.find((item) => item.path === '/opt/gjc-remote/.staging').mode = 0o700; }],
  ['group-writable releases', (snapshot) => { snapshot.objects.find((item) => item.path === '/opt/gjc-remote/releases').mode = 0o770; }],
  ['unbound release inode', (snapshot) => { snapshot.objects.find((item) => item.path === RELEASE).inode = '401'; }],
  ['unbound releases root', (snapshot) => { snapshot.objects.find((item) => item.path === '/opt/gjc-remote/releases').inode = '499'; }],
  ['V3 layout instead of independent published file hashes', (snapshot) => {
    delete snapshot.publishedRelease.files;
    snapshot.publishedRelease.layoutSha256 = hash('physical layout');
  }],
  ['root-owned management control', (snapshot) => { snapshot.objects.find((item) => item.path === CONTROL).uid = 0; }],
  ['management-owned inventory', (snapshot) => { snapshot.publishedRelease.files[0].facts.owner = 'uid:1000'; }],
  ['management-owned entrypoint', (snapshot) => { snapshot.publishedRelease.files[1].facts.owner = 'uid:1000'; }],
  ['group-writable entrypoint', (snapshot) => { snapshot.publishedRelease.files[1].facts.mode = 0o100660; }],
  ['world-writable addon', (snapshot) => { snapshot.publishedRelease.files[2].facts.mode = 0o100552; }],
  ['substituted release path', (snapshot) => { snapshot.publishedRelease.files[1].path = snapshot.daemonArgv[1] = '/opt/other/daemon/src/daemon.js'; }],
]) {
  test(`retention refuses ${name} even when both snapshots agree`, linux, async (t) => {
    const value = await fixture(t);
    value.documents['retained-dependencies.json'].snapshots.forEach(mutate);
    await value.save();
    const result = await verifyFirstInstallReports(value.input());
    assert.equal(result.status, 'BLOCKED');
    assert.ok(result.issues.some((issue) => issue.artifact === 'report-join'));
  });
}

test('root install and both statuses each retain a fresh management target-epoch bracket', linux, async (t) => {
  const value = await fixture(t);
  for (const name of ['install', 'running', 'stopped']) {
    const command = value.documents['commands.json'][name];
    assert.equal(command.targetEpochs.before.uid, 1000); assert.equal(command.targetEpochs.after.uid, 1000);
    assert.ok(BigInt(command.targetEpochs.before.endedAtBootNs) <= BigInt(command.startedAtBootNs));
    assert.ok(BigInt(command.targetEpochs.after.startedAtBootNs) >= BigInt(command.endedAtBootNs));
  }
  assert.equal(value.documents['commands.json'].install.uid, 0);
  assert.equal((await verifyFirstInstallReports(value.input())).status, 'CONSISTENT');
});

for (const name of ['install', 'running', 'stopped']) for (const [problem, mutate] of [
  ['missing pair', (command) => { delete command.targetEpochs; }],
  ['missing before', (command) => { delete command.targetEpochs.before; }],
  ['missing after', (command) => { delete command.targetEpochs.after; }],
  ['historic bracket reused', (command) => {
    for (const sample of Object.values(command.targetEpochs)) {
      sample.startedAtBootNs = ns(40); sample.endedAtBootNs = '40050000000';
    }
  }],
  ['stale before observation', (command) => {
    const end = BigInt(command.startedAtBootNs) - 5_000_000_001n;
    command.targetEpochs.before.startedAtBootNs = String(end - 50_000_000n); command.targetEpochs.before.endedAtBootNs = String(end);
  }],
  ['stale after observation', (command) => {
    const start = BigInt(command.endedAtBootNs) + 5_000_000_001n;
    command.targetEpochs.after.startedAtBootNs = String(start); command.targetEpochs.after.endedAtBootNs = String(start + 50_000_000n);
  }],
  ['before observation overlaps command', (command) => { command.targetEpochs.before.endedAtBootNs = String(BigInt(command.startedAtBootNs) + 1n); }],
  ['after observation predates command exit', (command) => { command.targetEpochs.after.startedAtBootNs = String(BigInt(command.endedAtBootNs) - 1n); }],
  ['root target collector', (command) => { command.targetEpochs.before.uid = 0; command.targetEpochs.after.uid = 0; }],
  ['boot drift', (command) => { command.targetEpochs.after.bootId = 'ffffffff-ffff-ffff-ffff-ffffffffffff'; }],
  ['target invocation drift', (command) => { command.targetEpochs.after.invocationId = 'e'.repeat(32); }],
  ['target activation tick drift', (command) => { command.targetEpochs.after.activeEnterMonotonicUsec = '1000001'; }],
]) {
  test(`${name} target epoch ${problem} blocks an otherwise complete externally bound JOIN`, linux, async (t) => {
    const value = await fixture(t); mutate(value.documents['commands.json'][name]); await value.save();
    const result = await verifyFirstInstallReports(value.input());
    assert.equal(result.status, 'BLOCKED'); assert.equal(result.externalBindingAuthenticated, false);
  });
}

test('canonical event key order is not REGISTER to PONG protocol order', linux, async (t) => {
  const value = await fixture(t);
  const events = JSON.parse((await readFile(join(value.evidencePath, 'startup-witness.json'))).toString()).applicationWitness.events;
  assert.deepEqual(Object.keys(events), ['pingAtNs', 'pongAtNs', 'registerOkAtNs', 'registeredAtNs']);
  assert.deepEqual(['registeredAtNs', 'registerOkAtNs', 'pingAtNs', 'pongAtNs'].map((key) => events[key]), [ns(55), ns(56), ns(57), ns(58)]);
  assert.equal((await verifyFirstInstallReports(value.input())).status, 'CONSISTENT');
});

test('lexically increasing timestamps cannot replace real protocol chronology even with matching hashes', linux, async (t) => {
  const value = await fixture(t);
  const witness = value.documents['startup-witness.json'];
  for (const receipt of [witness.applicationWitness, witness.preEnableWitness]) {
    receipt.events = { pingAtNs: ns(55), pongAtNs: ns(56), registerOkAtNs: ns(57), registeredAtNs: ns(58) };
  }
  for (const name of ['protected-running.json', 'protected-stopped.json']) for (const side of ['before', 'after']) {
    const record = value.documents[name][side].records.startup;
    record.value = buildServiceStartupProof({ ...record.value, applicationEvidenceFingerprint: jsonHash(witness.applicationWitness) });
    record.facts = facts(bytes(record.value), 503);
  }
  await value.save();
  assert.equal((await verifyFirstInstallReports(value.input())).status, 'BLOCKED');
});

test('the initial product receipt and reserved floor do not have the committed journal fingerprint', linux, async (t) => {
  const value = await fixture(t);
  assert.notEqual(value.journal[0].transactionFingerprint, value.journal.at(-1).transactionFingerprint);
  assert.notEqual(value.journal[1].transactionFingerprint, value.journal[0].transactionFingerprint);
  assert.equal((await verifyFirstInstallReports(value.input())).status, 'CONSISTENT');
  value.receipts.install.receipt.transactionFingerprint = value.journal.at(-1).transactionFingerprint;
  await value.save(); assert.notEqual((await verifyFirstInstallReports(value.input())).status, 'CONSISTENT');
});

for (const [name, mutate] of [
  ['other guest', (value) => { value.binding.guest = 'another-guest'; }],
  ['other signed F', (value) => { value.binding.applicationManifestFingerprint = '0'.repeat(64); }],
  ['candidate claims approval', (value) => { value.candidate.approved = true; }],
  ['self-declared PASS binding', (value) => { value.binding.PASS = true; }],
  ['source snapshot substitution', (value) => { value.binding.reviewedTreeSha256 = '0'.repeat(64); }],
  ['missing inspected copy', (value) => { delete value.candidate.copySha256; }],
  ['other expected candidate commitment', (value) => { value.binding.candidateCommitmentSha256 = hash('another commitment'); }],
  ['obsolete owner', (value) => { value.binding.fixtureOwner.identity = 'independent-fixture-provisioner'; }],
  ['obsolete retirement source', (value) => { value.documents['installer-retirement.json'].coverage.source = 'provisioner-owned-process-lifetimes'; }],
  ['missing launch commitment', (value) => { delete value.binding.launch.firstExecSha256; }],
  ['different command authorization', (value) => { value.documents['commands.json'].launch.operatorAuthorizationSha256 = hash('other authorization'); }],
  ['different command review', (value) => { value.documents['commands.json'].launch.independentReviewSha256 = hash('other review'); }],
  ['different observed copy', (value) => { value.documents['commands.json'].launch.observedCopySha256 = hash('other copy'); }],
  ['different command assurance', (value) => { value.documents['commands.json'].launch.liveSystemAssuranceSha256 = hash('other assurance'); }],
  ['different command launcher', (value) => { value.documents['commands.json'].launch.launcherSha256 = hash('other launcher'); }],
  ['different command reference', (value) => { value.documents['commands.json'].launch.referenceSha256 = hash('other reference'); }],
  ['different command profile', (value) => { value.documents['commands.json'].launch.osProfile = 'other-profile'; }],
  ['different retirement assurance', (value) => {
    value.documents['installer-retirement.json'].launchSha256 = jsonHash({ ...value.binding.launch, liveSystemAssuranceSha256: hash('other assurance') });
  }],
  ['uncommitted enabled unit', (value) => {
    for (const name of ['protected-running.json', 'protected-stopped.json']) for (const side of ['before', 'after']) {
      const bracket = value.documents[name][side]; bracket.journalEntries.pop();
      const last = bracket.journalEntries.at(-1).value;
      bracket.records.journalHead.value = buildServiceJournalHead({ ...bracket.records.journalHead.value, sequence: bracket.journalEntries.length,
        transactionFingerprint: last.transactionFingerprint, previousJournalFingerprint: last.previousJournalFingerprint });
      bracket.records.journalHead.facts = facts(bytes(bracket.records.journalHead.value), 505);
    }
  }],
  ['unavailable startup proof', (value) => { delete value.documents['protected-running.json'].before.records.startup; }],
  ['stale original boot', (value) => { value.documents['startup-witness.json'].trial.bootId = 'linux:ffffffff-ffff-ffff-ffff-ffffffffffff'; }],
  ['PONG on a different socket', (value) => { value.documents['startup-witness.json'].applicationWitness.clientSocket.inode = '999'; }],
  ['control PONG before application PING', (value) => { value.documents['startup-witness.json'].applicationWitness.events.pongAtNs = ns(56); }],
  ['lost original journal boundary', (value) => { value.documents['startup-witness.json'].preEnableJournalEvidence.originalBoundary.preStartCursor = 'later-tail'; }],
  ['installer still live', (value) => { value.documents['installer-retirement.json'].processes[0].exitEvidence = 'pid-still-running'; }],
  ['root status', (value) => { value.documents['commands.json'].running.uid = 0; }],
  ['direct launch profile as stop permit', (value) => { value.documents['exact-stop.json'].schema = value.binding.launch.profile; }],
  ['unconsumed separate stop permit', (value) => { value.documents['exact-stop-dispatch.json'].consumed = false; }],
  ['changed generation after stop', (value) => { value.documents['exact-stop-observation.json'].samples[1].proof.serviceGeneration = 2; }],
  ['replacement after signal', (value) => { value.documents['exact-stop-observation.json'].coverage.replacementObserved = true; }],
  ['partial quiescence', (value) => { value.documents['exact-stop-observation.json'].coverage.lostEvents = 1; }],
  ['deleted retained env', (value) => { value.documents['retained-dependencies.json'].snapshots[1].objects = value.documents['retained-dependencies.json'].snapshots[1].objects.filter((object) => object.kind !== 'file'); }],
  ['same bytes different retained inode', (value) => { value.documents['retained-dependencies.json'].snapshots[1].generationInventories.controller[0].inode = '9999'; }],
  ['dependency teardown as cleanup', (value) => { value.documents['retained-dependencies.json'].operationCloseout.retainedObjectsRemoved.push(value.candidate.subjects.environmentPath); }],
  ['changed peer lifetime', (value) => { value.documents['retained-dependencies.json'].snapshots[1].peer.startTime = '999999'; }],
  ['pre-enable peer replacement', (value) => {
    const witness = value.documents['startup-witness.json'].preEnableWitness;
    witness.peer = clone(witness.peer); witness.peer.image.inode = '902';
  }],
  ['post-stop peer replacement', (value) => { value.documents['retained-dependencies.json'].snapshots[1].peer.image.inode = '902'; }],
  ['published application file substitution', (value) => { value.documents['retained-dependencies.json'].snapshots[1].publishedRelease.files[1].facts.sha256 = '0'.repeat(64); }],
]) {
  test(`controlled JOIN refuses ${name} even when the supplied digest table matches those bytes`, linux, async (t) => {
    const value = await fixture(t); mutate(value); await value.save();
    const result = await verifyFirstInstallReports(value.input());
    assert.notEqual(result.status, 'CONSISTENT'); assert.equal(result.externalBindingAuthenticated, false);
  });
}

test('missing proof is BLOCKED, while known positive writes and attempted signal remain visible', linux, async (t) => {
  const value = await fixture(t); await rm(join(value.evidencePath, 'startup-witness.json'));
  const result = await verifyFirstInstallReports(value.input());
  assert.equal(result.status, 'BLOCKED'); assert.deepEqual(result.effects, { productWrites: 23, adminSignalAttempts: 1, adminDelivery: 'delivered' });
  assert.ok(result.issues.some((issue) => issue.artifact === 'startup-witness.json'));
});

test('failed install receipt/nonzero exit survives missing unrelated proof and never becomes zero-write refusal', linux, async (t) => {
  const value = await fixture(t);
  value.receipts.install = { status: 'refused', operation: 'install', code: 'SERVICE_STALE', message: 'service state is stale', writes: 7, ambiguous: true };
  value.documents['commands.json'].install.exitCode = 1;
  await value.save(); await rm(join(value.evidencePath, 'startup-witness.json'));
  const result = await verifyFirstInstallReports(value.input());
  assert.equal(result.status, 'OBSERVED_FAILURE'); assert.equal(result.effects.productWrites, 7);
  assert.ok(result.observedFailures.some((failure) => failure.artifact === 'install'));
  assert.ok(result.issues.some((issue) => issue.artifact === 'startup-witness.json'));
});

for (const name of ['install', 'running', 'stopped']) {
  test(`reported failed ${name} survives missing target epoch evidence`, linux, async (t) => {
    const value = await fixture(t);
    value.documents['commands.json'][name].exitCode = 1;
    delete value.documents['commands.json'][name].targetEpochs;
    await value.save();
    const result = await verifyFirstInstallReports(value.input());
    assert.equal(result.status, 'OBSERVED_FAILURE'); assert.equal(result.effects.productWrites, 23);
    assert.ok(result.observedFailures.some((failure) => failure.code === 'COMMAND_REPORTED_FAILURE' && failure.artifact === name));
  });
}

test('valid committed versus valid stopped receipt proof drift survives missing independent observation', linux, async (t) => {
  const value = await fixture(t);
  value.receipts.stopped.receipt = buildServiceStatusReceipt({ ...value.receipts.stopped.receipt, resourceProof: '0'.repeat(64) });
  await value.save(); await rm(join(value.evidencePath, 'exact-stop-observation.json'));
  const result = await verifyFirstInstallReports(value.input());
  assert.equal(result.status, 'OBSERVED_FAILURE');
  assert.ok(result.observedFailures.some((failure) => failure.code === 'COMMIT_STATUS_PROOF_MISMATCH' && failure.artifact === 'stopped'));
});

test('evidence mutation without independently updating expected hashes cannot pass', linux, async (t) => {
  const value = await fixture(t); value.documents['retained-dependencies.json'].owner.commitmentSha256 = '0'.repeat(64);
  await value.save({ bind: false }); assert.equal((await verifyFirstInstallReports(value.input())).status, 'BLOCKED');
});

test('binding supplied from candidate/evidence or through a link is not external input', linux, async (t) => {
  const value = await fixture(t);
  for (const root of [value.candidatePath, value.evidencePath]) {
    const copied = join(root, 'binding.json'); await writeFile(copied, bytes(value.binding), { mode: 0o600 });
    assert.notEqual((await verifyFirstInstallReports({ ...value.input(), binding: copied })).status, 'CONSISTENT');
    await rm(copied);
  }
  const target = value.bindingPath; value.bindingPath = join(dirname(target), 'alias.json'); await symlink(target, value.bindingPath);
  assert.equal((await verifyFirstInstallReports(value.input())).status, 'BLOCKED');
});

test('fixed reader refuses hardlinks, writable copies, oversized files, extras and aliased directories', linux, async (t) => {
  const value = await fixture(t), file = join(value.evidencePath, 'startup-witness.json');
  await chmod(file, 0o644); assert.equal((await verifyFirstInstallReports(value.input())).status, 'BLOCKED'); await chmod(file, 0o600);
  const hard = join(value.root, 'hardlink'); await link(file, hard); assert.equal((await verifyFirstInstallReports(value.input())).status, 'BLOCKED'); await rm(hard);
  const extra = join(value.evidencePath, 'secret.env'); await writeFile(extra, 'must not read', { mode: 0o600 });
  assert.equal((await verifyFirstInstallReports(value.input())).status, 'BLOCKED'); await rm(extra);
  const alias = join(value.root, 'evidence-alias'); await symlink(value.evidencePath, alias);
  assert.equal((await verifyFirstInstallReports({ ...value.input(), evidence: alias })).status, 'BLOCKED');
  await writeFile(file, Buffer.alloc(FIRST_INSTALL_REPORT_FILES['startup-witness.json'] + 1));
  assert.equal((await verifyFirstInstallReports(value.input())).status, 'BLOCKED');
});

test('plain candidate PASS/getters/proxies are never accepted as a substitute for independent inspection', async () => {
  let called = 0;
  const input = { candidate: { PASS: true }, binding: '/external/binding.json', evidence: '/reports' };
  assert.equal((await verifyFirstInstallReports(input)).status, 'BLOCKED');
  Object.defineProperty(input, 'candidate', { enumerable: true, get() { called += 1; throw Error('must not run'); } });
  assert.equal((await verifyFirstInstallReports(input)).status, 'BLOCKED'); assert.equal(called, 0);
  const proxy = new Proxy({}, { ownKeys() { called += 1; throw Error('must not run'); } });
  assert.equal((await verifyFirstInstallReports(proxy)).status, 'BLOCKED'); assert.equal(called, 0);
});

test('report source cannot select a guest, spawn a process or delete retained dependencies', async () => {
  const source = await readFile(new URL('../linux-first-install-reports.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(source, /from ['"]node:child_process['"]|\bspawn(?:Sync)?\s*\(|\bexecFile(?:Sync)?\s*\(|\bpidfd_send_signal\s*\(|\b(?:unlink|rename|rm|rmdir|writeFile|mkdir)\s*\(/);
  assert.match(source, /inspectFirstInstallCandidate\(\{ candidate: input\.candidate \}\)/);
});
