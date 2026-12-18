import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { chmod, link, mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { registerHooks } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { canonicalJsonBytes, canonicalJsonHash, utf8Compare } from '../../shared/strict-json.js';
import { buildBundleInventory } from '../../shared/deployment-envelope.js';
import {
  SERVICE_STORE_NAMESPACES, buildServiceStoreRegistration, buildServiceStoreRegistrationIncarnation,
  buildServiceFloorHistoryIntent, buildServiceFloorHistoryState, buildServiceFloorWitness,
  buildServiceArtifactBinding, buildServiceCandidateProof, buildServiceFinalProof, buildServiceJournalHead,
  buildServiceManifest, buildServiceOldProof, buildServicePlatformState, buildServiceReferenceRecord, buildServiceReferenceSlot,
  buildServiceResourceProof, buildServiceSequenceFloor, buildServiceStartupProof, buildServiceStatusReceipt,
  buildServiceTransaction, buildServiceTransitionProof, serviceKeyForTarget,
} from '../../shared/service-lifecycle-envelope.js';
import { canonicalServiceReceipt } from '../../native-control/src/service-cli.js';
import { exactStopRunningManager } from '../../native-control/scripts/linux-first-install-exact-stop-evidence.mjs';
import { FIRST_INSTALL_FIXED } from '../linux-first-install-stage.mjs';
import { statusPins } from '../prepare-linux-v3-status.mjs';
import { exerciseSuccessorJournal } from '../test-fixtures/linux-successor-journal.mjs';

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
const stdout = (value) => Buffer.concat([canonicalServiceReceipt(value), Buffer.from('\n')]);
const line = (value) => Buffer.concat([bytes(value), Buffer.from('\n')]);
const clone = structuredClone;
const sec = '1'.repeat(64);
const packageProof = { schemaVersion: 3, evidenceProfile: 'linux-package-v3' };
const identity = (inode, profile = 'service-control-directory', owner = 'uid:1000') => ({
  profile, kind: 'linux-service-object-v1', device: '1', inode: String(inode), mode: 0o40770, owner, securitySha256: sec,
});
const facts = (content, inode, mode = 0o100660) => ({ kind: 'linux-file-v1', device: '1', inode: String(inode), size: content.length,
  sha256: hash(content), mode, owner: 'uid:1000', securitySha256: sec });
const record = (path, value, inode) => ({ path, value, facts: facts(bytes(value), inode) });

function floorHistory(roles, base = 700) {
  const path = `${CONTROL}/floor`, history = { path: `${path}/history`, identity: identity(base), entries: [] };
  const tuple = { platform: 'linux', architecture: 'x64' };
  const encoded = ['gjc-remote/service-roles/v1', 'uid:1000', 'uid:1001', 'uid:1002', 'uid:1003', 'uid:0']
    .flatMap((field) => [Buffer.from(field.length.toString(16).padStart(16, '0'), 'hex'), Buffer.from(field)]);
  const rootBinding = { schemaVersion: 1, rootKind: 'control', rootPath: CONTROL, rootNonce: '4'.repeat(32),
    rolesFingerprint: hash(Buffer.concat(encoded)), identity: identity(600), bindingFingerprint: hash('native root witness'),
    directoryIdentities: Object.fromEntries(SERVICE_STORE_NAMESPACES.map((name, i) => [name, identity(660 + i)])) };
  const registration = buildServiceStoreRegistration({ ...tuple, roles, serviceRolesFingerprint: jsonHash(roles), rootBinding,
    historyRootIdentity: history.identity, historyRootIdentityFingerprint: jsonHash(history.identity) });
  const root = { ...tuple, rootBindingFingerprint: rootBinding.bindingFingerprint };
  const registered = { ...root, registrationFingerprint: registration.registrationFingerprint };
  const records = { registration: record(`${path}/store-registration.json`, registration, base + 1) };
  records.incarnation = record(`${history.path}/registration-incarnation.json`, buildServiceStoreRegistrationIncarnation({
    ...registered, historyRootIdentityFingerprint: registration.historyRootIdentityFingerprint,
    registrationRecordSha256: jsonHash(registration), registrationFileFacts: records.registration.facts }), base + 2);

  function append(action, tx, publication) {
    const revision = history.entries.length, inode = base + 10 * (revision + 1);
    const previous = history.entries.at(-1)?.state.value;
    const suffix = action ? `${action}-${tx.transactionFingerprint}-${tx.serviceKey}` : 'bootstrap';
    const entry = { path: `${history.path}/application-linux-x64-r${String(revision).padStart(16, '0')}-${suffix}`, identity: identity(inode) };
    const edge = { scope: 'application:linux:x64', revision, historyEntryIdentityFingerprint: jsonHash(entry.identity),
      previousHistoryStateFingerprint: previous?.stateFingerprint ?? null };
    const empty = { component: null, serviceKey: null, transactionId: null, transactionNonce: null, transactionFingerprint: null };
    const transaction = tx ? Object.fromEntries(Object.keys(empty).map((key) => [key, tx[key]])) : empty;
    const context = { ...registered, ...edge, action, ...transaction, historyEntryIdentity: entry.identity };
    const commit = action === 'commit';
    const floor = buildServiceSequenceFloor({ ...edge,
      highestReservedSequence: tx ? 15 : 0, highestReservedManifestFingerprint: tx ? FIRST_INSTALL_FIXED.applicationFingerprint : null,
      committedSequence: commit ? 15 : 0, committedManifestFingerprint: commit ? FIRST_INSTALL_FIXED.applicationFingerprint : null,
      committedPublicationFingerprint: publication ?? null, committedTransactionId: commit ? tx.transactionId : null,
      committedTransactionNonce: commit ? tx.transactionNonce : null, committedTransactionFingerprint: commit ? tx.transactionFingerprint : null,
      activeReservation: action === 'reserve' ? { ...transaction, sequence: 15, manifestFingerprint: FIRST_INSTALL_FIXED.applicationFingerprint } : null });
    const witness = buildServiceFloorWitness({ ...root, ...edge, state: 'stable', action: null, ...empty,
      currentFloorFingerprint: floor.floorFingerprint, intendedFloorFingerprint: null });
    if (action) {
      const intendedWitness = buildServiceFloorWitness({ ...root, ...edge, state: 'intent', action, ...transaction,
        currentFloorFingerprint: previous.floorFingerprint, intendedFloorFingerprint: floor.floorFingerprint });
      entry.intent = record(`${entry.path}/intent.json`, buildServiceFloorHistoryIntent({ ...context,
        previousFloorFingerprint: previous.floorFingerprint, previousWitnessFingerprint: previous.witnessFingerprint,
        previousFloorRecordSha256: previous.floorRecordSha256, previousWitnessRecordSha256: previous.witnessRecordSha256,
        previousFloorFileFacts: previous.floorFileFacts, previousWitnessFileFacts: previous.witnessFileFacts,
        intendedFloor: floor, intendedWitness, stableWitness: witness }), inode + 1);
    }
    records.applicationFloor = record(`${path}/application-linux-x64.json`, floor, inode + 2);
    records.applicationWitness = record(`${path}/application-linux-x64.witness.json`, witness, inode + 3);
    entry.state = record(`${entry.path}/state.json`, buildServiceFloorHistoryState({ ...context,
      intentFingerprint: entry.intent?.value.intentFingerprint ?? null, floorFingerprint: floor.floorFingerprint,
      witnessFingerprint: witness.witnessFingerprint, floorRecordSha256: jsonHash(floor), witnessRecordSha256: jsonHash(witness),
      floorFileFacts: records.applicationFloor.facts, witnessFileFacts: records.applicationWitness.facts }), inode + 4);
    history.entries.push(entry);
    return floor;
  }
  append(null);
  return { history, records, append };
}

async function fixture(t, { networkProfile = 'systemd-private', daemonPid = 42001, mutatePeer, mutateStartup,
  legacyJournal = false, legacyApplication = false, intentOverrides, applicationOverrides, spliceHistory = false,
  reserveTransaction = 0, commitTransaction = 1, illegalPhase, createEnablementDirectory = false } = {}) {
  const privateNetwork = networkProfile === 'systemd-private';
  const root = await realpath(await mkdtemp(join(tmpdir(), 'gjc-first-install-reports-'))); await chmod(root, 0o700);
  t.after(() => rm(root, { recursive: true, force: true }));
  const candidatePath = join(root, 'candidate'), evidencePath = join(root, 'evidence'), bindingRoot = join(root, 'external');
  for (const path of [candidatePath, evidencePath, bindingRoot]) await mkdir(path, { mode: 0o700 });
  const target = { component: 'daemon', hostId: 'gjc-first-install-daemon' }, serviceKey = serviceKeyForTarget(target);
  const roles = Object.fromEntries(Object.entries({ management: 1000, bot: 1001, recovery: 1002, daemon: 1003, system: 0 })
    .map(([key, uid]) => [key, { kind: 'uid', value: `uid:${uid}` }]));
  const configuration = { runtimePath: `${G}/controller/runtime/bin/bun`, workingDirectory: '/var/lib/gjc-first-install/work',
    homeDirectory: '/var/lib/gjc-first-install/home', logDirectory: '/var/log/gjc-first-install' };
  const releaseInventory = buildBundleInventory({ payloadEntries: [
    { path: 'daemon/src/daemon.js', size: 10, sha256: '2'.repeat(64), executablePolicy: 'forbidden' },
    { path: 'native-control/build/Release/native_control.node', size: 20, sha256: '3'.repeat(64), executablePolicy: 'required' },
  ] }, { platform: 'linux' });
  const candidate = { schemaVersion: 1, evidenceProfile: 'linux-package-v3', kind: 'gjc-first-install-unapproved-candidate', approved: false, fixed: FIRST_INSTALL_FIXED,
    sourceCommit: 'a'.repeat(40), reviewedTreeSha256: 'b'.repeat(64), commitmentSha256: 'c'.repeat(64), inventoryWrapperSha256: 'd'.repeat(64),
    copySha256: hash('inspected generation'),
    loadSpecificationSha256: 'e'.repeat(64), subjects: { hostId: target.hostId, target, serviceKey, roles, managementGid: 1000, peerUid: 1004,
      node: `${G}/controller/runtime/bin/node`, configuration, environmentPath: `/etc/gjc-remote/daemon-${serviceKey}.env`, networkProfile },
    release: { applicationFingerprint: FIRST_INSTALL_FIXED.applicationFingerprint, archiveSha256: FIRST_INSTALL_FIXED.archiveSha256,
      treeFingerprint: releaseInventory.treeFingerprint, bundledNativeManifest: 'f'.repeat(64) },
    template: { networkProfile, staged: { byteLength: 100, sha256: hash(`template ${networkProfile}`) } },
    closure: { independentFirstExecAuthority: false,
      osTrust: { profile: 'linux-x64-administered-os-v1', referenceSha256: hash('staged reference'), liveSystemVerified: false },
      launcher: { path: 'native-control/scripts/install-linux.sh', sha256: hash('launcher'), byteLength: 8 } },
    effects: { retainedOwner: 'guest-administrator', operatorAuthorizationRequired: true, independentReviewRequired: true },
    tree: { controller: [{ path: 'runtime/bin/bun', kind: 'file', mode: 0o555, byteLength: 30, sha256: '5'.repeat(64), target: null },
      { path: 'runtime/bin/node', kind: 'file', mode: 0o555, byteLength: 45, sha256: hash('node'), target: null }],
      system: [{ path: 'lib/loader.so', kind: 'file', mode: 0o555, byteLength: 40, sha256: '6'.repeat(64), target: null }] } };
  const collectors = Object.fromEntries(['commands', 'management', 'daemon', 'peer', 'original', 'adminHelper', 'retirement', 'retention']
    .map((name, index) => [name, hash(Buffer.from(`controlled-${index}`))]));
  const launch = { profile: 'direct-reviewed-copy-v1', operatorAuthorizationSha256: hash('explicit operator consent'),
    independentReviewSha256: hash('independent code and bytes review'), reviewedCopySha256: candidate.copySha256, observedCopySha256: candidate.copySha256,
    firstExecSha256: hash('first exec'), runtimeClosureSha256: hash('runtime closure'), osProfile: candidate.closure.osTrust.profile,
    referenceSha256: candidate.closure.osTrust.referenceSha256, launcherSha256: candidate.closure.launcher.sha256,
    liveSystemResolution: 'admin-managed-protected', liveSystemAssuranceSha256: hash('administrator assurance') };
  const owner = { identity: 'guest-administrator', lifetime: 'until-explicit-fixture-disposition', commitmentSha256: '7'.repeat(64) };
  const binding = { ...packageProof, kind: 'gjc-first-install-external-report-binding', guest: FIRST_INSTALL_FIXED.guest, generationPath: G,
    candidateCommitmentSha256: candidate.commitmentSha256, sourceCommit: candidate.sourceCommit, reviewedTreeSha256: candidate.reviewedTreeSha256,
    inventoryWrapperSha256: candidate.inventoryWrapperSha256, loadSpecificationSha256: candidate.loadSpecificationSha256,
    subjectsSha256: jsonHash(candidate.subjects), closureSha256: jsonHash(candidate.closure), effectsSha256: jsonHash(candidate.effects),
    applicationManifestFingerprint: FIRST_INSTALL_FIXED.applicationFingerprint, archiveSha256: FIRST_INSTALL_FIXED.archiveSha256, launch, collectors, fixtureOwner: owner, files: {} };
  const finalDropIn = '8'.repeat(64);
  const resourceFingerprint = (enablementLink, dropinSha256 = finalDropIn) => jsonHash({ kind: 'linux-service-resource/v1', component: 'daemon', serviceKey,
    botUnitSha256: null, templateSha256: candidate.template.staged.sha256, dropinSha256, enablementLink });
  const resource = buildServiceResourceProof({ serviceKey, component: 'daemon', platform: 'linux', architecture: 'x64', operation: 'install', serviceGeneration: 1,
    applicationManifestFingerprint: FIRST_INSTALL_FIXED.applicationFingerprint, shawlManifestFingerprint: null, configurationFingerprint: jsonHash(configuration),
    rolesFingerprint: jsonHash(roles), transactionId: 'txn-g004', transactionNonce: '9'.repeat(32), predecessorResourceProof: null,
    platformResourceFingerprint: resourceFingerprint('owned'), platformState: buildServicePlatformState('linux', 'final') });
  const manifest = buildServiceManifest({ serviceKey, component: 'daemon', platform: 'linux', architecture: 'x64', serviceGeneration: 1,
    applicationManifestFingerprint: FIRST_INSTALL_FIXED.applicationFingerprint, shawlManifestFingerprint: null, predecessorManifestFingerprint: null,
    configuration, configurationFingerprint: resource.configurationFingerprint, roles, rolesFingerprint: resource.rolesFingerprint,
    resourceProof: resource.resourceProof, platformState: buildServicePlatformState('linux', 'final') });
  const old = buildServiceOldProof({ disposition: 'absent', manifestFingerprint: null, resourceProof: null, applicationManifestFingerprint: null,
    shawlManifestFingerprint: null, serviceGeneration: 0, activation: 'disabled-not-startable' }, 'linux');
  const candidateProof = buildServiceCandidateProof({ disposition: 'release', applicationManifestFingerprint: FIRST_INSTALL_FIXED.applicationFingerprint,
    shawlManifestFingerprint: null, releaseSequence: 15, releaseTreeFingerprint: candidate.release.treeFingerprint, compatibilityFingerprint: 'a'.repeat(64) }, 'linux');
  const transition = buildServiceTransitionProof({ oldFingerprint: old.oldFingerprint, candidateFingerprint: candidateProof.candidateFingerprint,
    expectedBeforeResourceFingerprint: null, expectedAfterResourceFingerprint: resource.platformResourceFingerprint,
    platformResourceFingerprint: resourceFingerprint('absent', 'b'.repeat(64)), platformState: buildServicePlatformState('linux', 'trial') }, 'linux');
  const final = buildServiceFinalProof({ disposition: 'stable', manifestFingerprint: manifest.manifestFingerprint, resourceProof: resource.resourceProof,
    applicationManifestFingerprint: FIRST_INSTALL_FIXED.applicationFingerprint, shawlManifestFingerprint: null, serviceGeneration: 1, activation: 'enabled' }, 'linux');
  const releaseIdentity = { ...identity(400, 'service-release-directory', 'uid:0'), mode: 0o40550 };
  const publication = {
    scratchIdentity: { ...identity(401, 'service-staging-directory', 'uid:0'), mode: 0o40700 },
    sourceIdentity: releaseIdentity, destinationRootIdentity: { ...identity(402, 'service-release-directory', 'uid:0'), mode: 0o40750 },
    layoutSha256: hash('physical layout'), archiveSha256: FIRST_INSTALL_FIXED.archiveSha256,
    floorFingerprint: null, expectedAbsent: true,
  };
  const store = floorHistory(roles);
  const journal = [];
  const publicationPhases = legacyJournal ? [] : [['publication-intent', 'intent'], ['publication-observed', 'observed']];
  const actions = (phase) => Array.from({ length: 4 }, () =>
    [[phase, 'intent'], [phase, 'action'], [phase, 'observed']]).flat();
  for (const [phase, substep] of [
    ['prepared', 'none'], ['sequence-reserved', 'observed'], ...publicationPhases, ['release-published', 'observed'],
    ...actions('transition-marker-intent'),
    ['trial-start-intent', 'intent'], ['trial-start-intent', 'action'], ['trial-start-observed', 'observed'],
    ...(illegalPhase ? [[illegalPhase, 'observed']] : []),
    ['starting', 'intent'], ['startup-observed', 'observed'],
    ...actions('activation-observed'),
    ...(createEnablementDirectory ? ['intent', 'action', 'observed'].map(step => ['activation-observed', step]) : []),
    ['committed', 'observed'],
  ]) {
    const publicationEvidence = phase === 'publication-intent' ? { ...publication, ...intentOverrides } : phase === 'publication-observed' ? publication : null;
    journal.push(buildServiceTransaction({ ...(legacyJournal ? {} : { ...packageProof, publicationEvidence }),
      transactionId: resource.transactionId, transactionNonce: resource.transactionNonce, operation: 'install', component: 'daemon',
      serviceKey, platform: 'linux', architecture: 'x64', serviceGeneration: 1, old, candidate: candidateProof, transition, final,
      phase, substep,
      previousJournalFingerprint: journal.at(-1)?.transactionFingerprint ?? null }));
    if (phase === 'sequence-reserved') {
      const reserved = store.append('reserve', journal[reserveTransaction]);
      publication.floorFingerprint = spliceHistory
        ? floorHistory(roles, 800).append('reserve', journal[0]).floorFingerprint : reserved.floorFingerprint;
    }
  }
  const original = { serviceKey, serviceGeneration: 1, manifestFingerprint: manifest.manifestFingerprint, resourceProof: resource.resourceProof,
    applicationManifestFingerprint: FIRST_INSTALL_FIXED.applicationFingerprint, bootId: '01234567-89ab-cdef-0123-456789abcdef', invocationId: 'c'.repeat(32),
    pid: daemonPid, startTicks: '123456', owner: { uid: 1003, gid: 1003, groups: [1003] },
    executable: { path: configuration.runtimePath, device: '1', inode: '100', sha256: candidate.tree.controller[0].sha256 },
    cgroup: `/system.slice/gjc-remote-daemon@${serviceKey}.service`, networkNamespace: { device: '4', inode: '200' },
    pidNamespace: { device: '4', inode: '201' }, mountNamespace: { device: '4', inode: '202' }, trialSocketInode: '777' };
  const status = (service) => ({ status: 'ok', operation: 'status', writes: 0, receipt: buildServiceStatusReceipt({ component: 'daemon', serviceKey,
    platform: 'linux', architecture: 'x64', serviceGeneration: 1, manifestFingerprint: manifest.manifestFingerprint, resourceProof: resource.resourceProof,
    transactionFingerprint: null, ownership: 'owned', service, activation: 'enabled', tree: 'unknown', startupEvidence: 'unavailable',
    connectivityObservation: 'unknown', providerHealth: 'unknown', workspaceHealth: 'unknown', supervisorProvenance: 'not-applicable', recovery: 'clean', observedAtMs: 1 }) });
  const receipts = { install: { status: 'ok', operation: 'install', writes: 23, receipt: { operation: 'install', transactionId: resource.transactionId,
    transactionFingerprint: journal[0].transactionFingerprint, serviceGeneration: 1, writes: 23 } }, running: status('running'), stopped: status('stopped') };
  const manager = exactStopRunningManager(original);
  const policy = { template: { path: manager.FragmentPath, device: '1', inode: '301', sha256: candidate.template.staged.sha256, uid: 0, mode: 0o644, accessAcl: null },
    dropIn: { path: manager.DropInPaths, device: '1', inode: '302', sha256: finalDropIn, uid: 0, mode: 0o644, accessAcl: null },
    enablement: { path: `/etc/systemd/system/multi-user.target.wants/gjc-remote-daemon@${serviceKey}.service`, device: '1', inode: '303', target: manager.FragmentPath, uid: 0, mode: 0o777 },
    directories: ['/', '/etc', '/etc/systemd', '/etc/systemd/system', `/etc/systemd/system/gjc-remote-daemon@${serviceKey}.service.d`, '/etc/systemd/system/multi-user.target.wants']
      .sort().map((path, index) => ({ path, device: '1', inode: String(310 + index), uid: 0, mode: 0o755, accessAcl: null, defaultAcl: null })) };
  const command = (operation, uid, pid, start, end) => ({ argv: ['gjc-remote-service', operation], uid, gid: uid, pid, startTicks: '123000',
    startedAtBootNs: ns(start), endedAtBootNs: ns(end), exitCode: 0, signal: null, stdoutSha256: null, stderr: { byteLength: 0, sha256: hash(Buffer.alloc(0)) } });
  const commands = { schemaVersion: 1, kind: 'gjc-first-install-command-observations', guest: FIRST_INSTALL_FIXED.guest, generationPath: G,
    bootId: original.bootId, collectorSha256: collectors.commands, launch: clone(launch), install: command('install', 0, 41000, 50, 90),
    running: command('status', 1000, 43000, 97, 98), stopped: { ...command('status', 1000, 43001, 133, 134),
      startedAtBootNs: '133100000000', endedAtBootNs: '133200000000' } };
  const targetEpoch = (start, end) => ({ schemaVersion: 1, kind: 'gjc-first-install-target-epoch', target: 'multi-user.target',
    bootId: original.bootId, uid: 1000, startedAtBootNs: String(start), endedAtBootNs: String(end), invocationId: 'd'.repeat(32),
    activeEnterMonotonicUsec: '1000000', loadState: 'loaded', activeState: 'active', subState: 'active' });
  for (const result of [commands.install, commands.running, commands.stopped]) {
    const start = BigInt(result.startedAtBootNs), end = BigInt(result.endedAtBootNs);
    result.targetEpochs = { before: targetEpoch(start - 100_000_000n, start - 50_000_000n),
      after: targetEpoch(end + 50_000_000n, end + 100_000_000n) };
  }
  const retirement = { schemaVersion: 1, kind: 'gjc-first-install-installer-retirement', collectorSha256: collectors.retirement, launchSha256: jsonHash(launch),
    bootId: original.bootId, coverage: { source: 'guest-administrator-owned-process-lifetimes', fromBootNs: ns(49), toBootNs: ns(91), lostEvents: 0 },
    processes: [{ pid: 41000, startTicks: '123000', uid: 0, exitEvidence: 'original-pidfd-readable', exitedAtBootNs: ns(90) }], retiredAtBootNs: ns(91) };
  const daemon = { pid: original.pid, parentPid: 1, startTime: original.startTicks, uid: 1003, gid: 1003, groups: [1003], executable: original.executable.path,
    image: { device: '1', inode: '100', size: '30', mode: 0o100555, uid: 0, gid: 0, sha256: original.executable.sha256 },
    bootId: `linux:${original.bootId}`, netns: original.networkNamespace, cgroup: { path: `/sys/fs/cgroup${original.cgroup}`, identity: { device: '4', inode: '203' } } };
  const peer = { pid: 42000, parentPid: 1, startTime: '123400', uid: 1004, gid: 1004, groups: [1004],
    executable: candidate.subjects.node, bootId: daemon.bootId, netns: original.networkNamespace,
    image: { device: '1', inode: '901', size: '45', mode: 0o100555, uid: 0, gid: 0, sha256: hash('node') },
    cgroup: { path: '/sys/fs/cgroup/system.slice/gjc-first-install-registry.service', identity: { device: '4', inode: '204' } } };
  // Mutate before fingerprinting and copying to exercise a coherent substitution.
  mutatePeer?.(peer, daemon);
  const trial = { unitName: `gjc-remote-daemon@${serviceKey}.service`, bootId: daemon.bootId, boundaryMs: 1000, preStartCursor: '', invocationId: original.invocationId,
    mainPid: original.pid, mainStartTime: original.startTicks, executable: original.executable.path, owner: 'uid:1003', cgroupPath: daemon.cgroup.path,
    cgroupIdentity: daemon.cgroup.identity, treeFingerprint: 'd'.repeat(64), cgroupTreeFingerprint: 'e'.repeat(64), cgroupMemberFingerprint: 'f'.repeat(64),
    transactionFingerprint: journal.find((tx) => tx.phase === 'trial-start-observed').transactionFingerprint,
    resourceFingerprint: transition.platformResourceFingerprint, releaseFingerprint: FIRST_INSTALL_FIXED.applicationFingerprint };
  const journalEvidence = (resourceFingerprint) => ({ manager: { unitName: trial.unitName, bootId: trial.bootId, invocationId: original.invocationId, mainPid: original.pid,
    activeState: 'active', subState: 'running', cgroupPath: trial.cgroupPath, cgroupIdentity: trial.cgroupIdentity,
    releaseFingerprint: FIRST_INSTALL_FIXED.applicationFingerprint, configurationFingerprint: manifest.configurationFingerprint,
    resourceFingerprint, transactionFingerprint: trial.transactionFingerprint },
  originalBoundary: { preStartCursor: '', boundaryMs: 1000, bootId: trial.bootId },
  journalRecords: [{ cursor: 'fresh-A', unitName: trial.unitName, bootId: trial.bootId, invocationId: original.invocationId, pid: original.pid,
    realtimeMs: 1001, monotonicUsec: '60000000' }] });
  const socket = { localAddress: '127.0.0.1', localPort: 40000, remoteAddress: '127.0.0.1', remotePort: 13791, inode: original.trialSocketInode, fds: [10] };
  const witness = (resourceFingerprint, evidence) => ({ schemaVersion: 1, kind: 'gjc-linux-install-application-witness/v1', operationId: 'a'.repeat(64), unitName: trial.unitName,
    releaseFingerprint: FIRST_INSTALL_FIXED.applicationFingerprint, configurationFingerprint: manifest.configurationFingerprint,
    transactionFingerprint: trial.transactionFingerprint, resourceFingerprint, bootId: trial.bootId, invocationId: original.invocationId,
    originalBoundaryFingerprint: jsonHash(evidence.originalBoundary), journalEvidenceFingerprint: jsonHash(evidence), daemon, peer, clientSocket: socket,
    peerSocket: { ...socket, inode: '778', localPort: socket.remotePort, remotePort: socket.localPort }, socketGeneration: 1,
    events: { registeredAtNs: ns(55), registerOkAtNs: ns(56), pingAtNs: ns(57), pongAtNs: ns(58) }, observedAtNs: ns(61), expiresAtNs: ns(110) });
  const startupWitness = { schemaVersion: 1, kind: 'gjc-first-install-startup-observation', collectorSha256: collectors.daemon, peerCollectorSha256: collectors.peer, trial,
    journalEvidence: journalEvidence(trial.resourceFingerprint), preEnableJournalEvidence: journalEvidence(resourceFingerprint('absent')) };
  startupWitness.applicationWitness = witness(trial.resourceFingerprint, startupWitness.journalEvidence);
  startupWitness.preEnableWitness = witness(resourceFingerprint('absent'), startupWitness.preEnableJournalEvidence);
  mutateStartup?.(startupWitness);
  const startup = buildServiceStartupProof({ component: 'daemon', serviceKey, platform: 'linux', architecture: 'x64', serviceGeneration: 1,
    transactionId: resource.transactionId, resourceProof: resource.resourceProof, applicationManifestFingerprint: FIRST_INSTALL_FIXED.applicationFingerprint,
    bootFingerprint: jsonHash({ kind: 'linux-boot/v1', bootId: trial.bootId }),
    processEpochFingerprint: jsonHash({ kind: 'linux-process-epoch/v1', pid: original.pid, startTime: original.startTicks, executable: original.executable.path, owner: 'uid:1003' }),
    platformEvidenceFingerprint: jsonHash({ kind: 'linux-platform-evidence/v1', unitName: trial.unitName, transactionFingerprint: trial.transactionFingerprint,
      invocationId: trial.invocationId, mainPid: trial.mainPid, cgroupPath: trial.cgroupPath, cgroupIdentity: trial.cgroupIdentity,
      cgroupTreeFingerprint: trial.cgroupTreeFingerprint, cgroupMemberFingerprint: trial.cgroupMemberFingerprint, preStartCursor: trial.preStartCursor }),
    applicationEvidenceFingerprint: jsonHash(startupWitness.applicationWitness), platformState: buildServicePlatformState('linux', 'trial'),
    startBoundaryMs: 1000, observedAtMs: 1001, expiresAtMs: 61000, startupEvidence: 'fresh-current-epoch', connectivityObservation: 'startup-only' });
  const artifactProof = legacyApplication ? {} : { ...packageProof, layoutSha256: publication.layoutSha256,
    settlementFingerprint: legacyJournal ? hash('missing publication') : journal.find((tx) => tx.phase === 'publication-observed').transactionFingerprint,
    ...applicationOverrides };
  const artifact = buildServiceArtifactBinding({ ...artifactProof, artifactKind: 'application', rootKind: 'releases', artifactFingerprint: FIRST_INSTALL_FIXED.archiveSha256,
    manifestFingerprint: FIRST_INSTALL_FIXED.applicationFingerprint, treeFingerprint: candidate.release.treeFingerprint,
    directoryIdentity: releaseIdentity, directoryIdentityFingerprint: jsonHash(releaseIdentity) }, 'linux');
  const sharedTemplate = buildServiceArtifactBinding({ artifactKind: 'shared-template', rootKind: null, artifactFingerprint: candidate.template.staged.sha256,
    manifestFingerprint: null, treeFingerprint: null, directoryIdentity: null, directoryIdentityFingerprint: null }, 'linux');
  const references = buildServiceReferenceRecord({ serviceKey, component: 'daemon', platform: 'linux', architecture: 'x64', serviceGeneration: 1,
    current: buildServiceReferenceSlot({ serviceGeneration: 1, transactionId: resource.transactionId, transactionNonce: resource.transactionNonce,
      artifacts: [artifact, sharedTemplate] }, { platform: 'linux', component: 'daemon' }), previous: null, provisional: null });
  store.append('commit', journal[commitTransaction], artifact.bindingFingerprint);
  const head = buildServiceJournalHead({ serviceKey, component: 'daemon', platform: 'linux', architecture: 'x64', sequence: journal.length, serviceGeneration: 1,
    transactionId: resource.transactionId, transactionNonce: resource.transactionNonce, transactionFingerprint: journal.at(-1).transactionFingerprint,
    previousJournalFingerprint: journal.at(-1).previousJournalFingerprint });
  const records = { manifest: record(`${CONTROL}/manifest/${serviceKey}/current.json`, manifest, 501), resource: record(`${CONTROL}/manifest/${serviceKey}/current-resource.json`, resource, 502),
    startup: record(`${CONTROL}/manifest/${serviceKey}/startup.json`, startup, 503), references: record(`${CONTROL}/reference/${serviceKey}.json`, references, 504),
    journalHead: record(`${CONTROL}/transaction/${serviceKey}/head.json`, head, 505), ...store.records };
  const snapshot = (second) => ({ atBootNs: ns(second), bootId: original.bootId,
    actor: { uid: 1000, codeSha256: collectors.management, capabilities: 'none', tracing: false }, controlRootIdentity: identity(600),
    records: clone(records), history: clone(store.history),
    journalEntries: journal.map((tx, index) => record(`${CONTROL}/transaction/${serviceKey}/entry-${String(index + 1).padStart(16, '0')}.json`, clone(tx), 610 + index)),
    absences: [`${CONTROL}/manifest/${serviceKey}/previous.json`, `${CONTROL}/manifest/${serviceKey}/previous-resource.json`, `${CONTROL}/manual/${serviceKey}`, `${CONTROL}/tombstone/${serviceKey}`]
      .sort(utf8Compare).map((path) => ({ path, parentPath: dirname(path), parentIdentity: identity(650), missingSegments: [path.slice(path.lastIndexOf('/') + 1)] })) });
  const running = { ...packageProof, kind: 'gjc-first-install-protected-bracket', before: snapshot(96), after: snapshot(99) };
  const stopped = { ...packageProof, kind: 'gjc-first-install-protected-bracket', before: snapshot(133), after: snapshot(134) };
  const originalEvidence = { schema: 'exact-stop-original/v1', commitmentSha256: candidate.commitmentSha256, collectorSha256: collectors.original,
    observedAtBootNs: ns(99), installerRetiredAtBootNs: retirement.retiredAtBootNs, installerRetirementSha256: null, original,
    runningStatus: receipts.running, statusExitCode: 0, statusCallerUid: 1000, manifest, resource, policy, manager };
  const permit = { schema: 'exact-stop/v1', guest: FIRST_INSTALL_FIXED.guest, generationRoot: G, commitmentSha256: candidate.commitmentSha256,
    helperSha256: collectors.adminHelper, originalEvidenceSha256: null, issuedAtBootNs: ns(100), expiresAtBootNs: ns(130), original };
  const dispatch = { schema: 'exact-stop-dispatch/v1', commitmentSha256: candidate.commitmentSha256, permitSha256: null, consumed: true, attempt: 1,
    consumedAtBootNs: ns(101), actor: { bootId: original.bootId, pid: 42002, startTicks: '124000', owner: original.owner } };
  const admin = { schema: 'exact-stop-admin/v1', scope: 'ADMIN', outcome: 'delivered', code: 'ORIGINAL_SIGTERM_DELIVERED', permitSha256: null, dispatchSha256: null,
    permitConsumed: true, signalAttempts: 1, dispatchAtBootNs: ns(102), completedAtBootNs: '102100000000', before: 'matched', after: 'alive', pidfdClosed: true,
    managerReaderRetired: true, storeWrites: 0, policyWrites: 0, stoppedAccepted: false };
  const proof = Object.fromEntries(['serviceKey', 'serviceGeneration', 'manifestFingerprint', 'resourceProof', 'applicationManifestFingerprint'].map((key) => [key, original[key]]));
  const samples = [{ atBootNs: '101900000000', proof: clone(proof), policy: clone(policy), manager: clone(manager), originalExited: false,
    exitEvidence: 'not-exited', cgroupPids: [original.pid], descendants: [], trialSocketRetired: false, retiredSocketInode: null }];
  for (let second = 103; second <= 134; second += 1) samples.push({ atBootNs: ns(second), proof: clone(proof), policy: clone(policy),
    manager: { ...manager, ActiveState: 'inactive', SubState: 'dead', MainPID: '0', ExecMainCode: '1', ExecMainStatus: '0',
      ExecMainPID: String(original.pid), UID: '[not set]', ControlGroup: '' },
    originalExited: true, exitEvidence: 'original-pidfd-readable', cgroupPids: [], descendants: [], trialSocketRetired: true, retiredSocketInode: original.trialSocketInode });
  const observation = { schema: 'exact-stop-observation/v1', commitmentSha256: candidate.commitmentSha256, permitSha256: null, bootId: original.bootId,
    actors: { management: { uid: 1000, codeSha256: collectors.management, capabilities: 'none', tracing: false },
      daemon: { uid: 1003, codeSha256: collectors.daemon, capabilities: 'none', tracing: false } },
    coverage: { source: 'manager-and-cgroup-events', fromBootNs: ns(101), toBootNs: ns(134), lostEvents: 0, originalPidfdHeld: true,
      invocationIds: [original.invocationId], replacementObserved: false, pendingRestartObserved: false }, samples,
    stoppedStatus: { exitCode: 0, callerUid: 1000, startedAtBootNs: commands.stopped.startedAtBootNs, endedAtBootNs: commands.stopped.endedAtBootNs,
      beforeSample: 31, afterSample: 32, stdoutSha256: null } };
  const objectPaths = [G, `${G}/controller`, `${G}/system`, ...optDirectories, CONTROL, '/var/lib/gjc-remote/host-state',
    configuration.workingDirectory, configuration.homeDirectory, configuration.logDirectory, '/etc/gjc-first-install/g003-first-install-v1', '/etc/gjc-remote',
    candidate.subjects.environmentPath].sort(utf8Compare);
  const retainedObjects = objectPaths.map((path, index) => ({ path, kind: path === candidate.subjects.environmentPath ? 'file' : 'directory',
    device: '1', inode: path === CONTROL ? '600' : path === RELEASE ? '400' : path === '/opt/gjc-remote/releases' ? '402' : String(700 + index),
    uid: path === CONTROL ? 1000 : [configuration.workingDirectory, configuration.homeDirectory, configuration.logDirectory, '/var/lib/gjc-remote/host-state'].includes(path) ? 1003 : 0,
    gid: 0, mode: path === candidate.subjects.environmentPath ? 0o600 : path === CONTROL ? 0o770 : path === RELEASE ? 0o550 :
      ['/opt', '/opt/gjc-first-install', G, `${G}/controller`].includes(path) ? 0o755 :
        path.startsWith('/opt/') ? 0o750 : 0o700, securitySha256: sec }));
  const publicationFiles = [...releaseInventory.payloadEntries, { path: 'bundle-files.json', size: bytes(releaseInventory).length,
    sha256: hash(bytes(releaseInventory)), executablePolicy: 'forbidden' }].sort((left, right) => utf8Compare(left.path, right.path))
    .map((file, index) => ({ path: `${RELEASE}/${file.path}`,
      facts: { ...facts(Buffer.alloc(0), 800 + index, file.executablePolicy === 'required' ? 0o100550 : 0o100440), owner: 'uid:0', size: file.size, sha256: file.sha256 } }));
  const retainedSnapshot = (second) => ({ atBootNs: ns(second), bootId: original.bootId, objects: clone(retainedObjects),
    generationInventories: Object.fromEntries(['controller', 'system'].map((rootName, rootIndex) => [rootName, candidate.tree[rootName].map((file, index) => ({ ...file,
      device: '1', inode: rootName === 'controller' && file.path === 'runtime/bin/bun' ? '100' : String(900 + rootIndex * 100 + index), uid: 0, gid: 0, nlink: 1, securitySha256: sec }))])),
    publishedRelease: { inventory: clone(releaseInventory), files: clone(publicationFiles) },
    daemonArgv: [configuration.runtimePath, `${RELEASE}/daemon/src/daemon.js`], peer: clone(peer),
    namespace: { networkProfile, identity: clone(original.networkNamespace),
      guestIdentity: privateNetwork ? { device: '4', inode: '205' } : clone(original.networkNamespace),
      interfaces: privateNetwork ? ['lo'] : null, externalRoutes: privateNetwork ? [] : null } });
  const retained = { schemaVersion: 1, kind: 'gjc-first-install-retained-dependencies', collectorSha256: collectors.retention, owner,
    snapshots: [retainedSnapshot(96), retainedSnapshot(134)], operationCloseout: { closedDescriptors: true, closedActors: true,
      unreferencedScratchRemoved: [], retainedObjectsRemoved: [], policyWrites: 0, storeWrites: 0 } };
  const documents = { 'commands.json': commands, 'protected-running.json': running, 'protected-stopped.json': stopped,
    'startup-witness.json': startupWitness, 'installer-retirement.json': retirement, 'retained-dependencies.json': retained,
    'exact-stop.json': permit, 'exact-stop-original.json': originalEvidence, 'exact-stop-dispatch.json': dispatch,
    'exact-stop-admin.json': admin, 'exact-stop-observation.json': observation };
  const value = { root, candidatePath, evidencePath, bindingPath: join(bindingRoot, 'binding.json'), candidate, binding, documents, receipts, journal,
    input() { return { candidate: this.candidatePath, binding: this.bindingPath, evidence: this.evidencePath }; },
    async save({ omit = [], bind = true } = {}) {
      await writeFile(join(candidatePath, 'inspected-double.json'), bytes({ marker: 'controlled-offline-inspection-double', candidate: this.candidate }), { mode: 0o600 });
      originalEvidence.installerRetirementSha256 = hash(bytes(documents['installer-retirement.json']));
      permit.originalEvidenceSha256 = hash(bytes(documents['exact-stop-original.json']));
      dispatch.permitSha256 = hash(bytes(documents['exact-stop.json']));
      admin.permitSha256 = dispatch.permitSha256; admin.dispatchSha256 = hash(bytes(documents['exact-stop-dispatch.json']));
      observation.permitSha256 = dispatch.permitSha256; observation.stoppedStatus.stdoutSha256 = hash(stdout(this.receipts.stopped));
      for (const name of ['install', 'running', 'stopped']) commands[name].stdoutSha256 = hash(stdout(this.receipts[name]));
      const output = { ...Object.fromEntries(Object.entries(documents).map(([name, data]) => [name, name === 'exact-stop-admin.json' ? line(data) : bytes(data)])),
        ...Object.fromEntries(Object.entries(this.receipts).map(([name, data]) => [`${name}.stdout`, stdout(data)])) };
      for (const [name, content] of Object.entries(output)) {
        if (!omit.includes(name)) { await writeFile(join(evidencePath, name), content, { mode: 0o600 }); await chmod(join(evidencePath, name), 0o600); }
        if (bind) this.binding.files[name] = { byteLength: content.length, sha256: hash(content) };
      }
      await writeFile(this.bindingPath, bytes(this.binding), { mode: 0o600 });
    },
  };
  await value.save(); return value;
}

for (const createEnablementDirectory of [false, true]) {
  test(`successor journal requires a complete ${createEnablementDirectory ? 38 : 35}-entry installation`, async t => {
    const f = await fixture(t, { createEnablementDirectory });
    exerciseSuccessorJournal(f.documents['protected-running.json'].before, f.candidate);
  });
}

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
