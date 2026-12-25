import { createHash } from 'node:crypto';
import { chmod, mkdir, mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { canonicalJsonBytes, canonicalJsonHash, utf8Compare } from '../../shared/strict-json.js';
import { buildBundleInventory } from '../../shared/deployment-envelope.js';
import {
  SERVICE_STORE_NAMESPACES, buildServiceArtifactBinding, buildServiceCandidateProof, buildServiceFinalProof,
  buildServiceFloorHistoryIntent, buildServiceFloorHistoryState, buildServiceFloorWitness,
  buildServiceJournalHead, buildServiceManifest, buildServiceOldProof, buildServicePlatformState,
  buildServiceReferenceRecord, buildServiceReferenceSlot, buildServiceResourceProof, buildServiceSequenceFloor,
  buildServiceStartupProof, buildServiceStatusReceipt, buildServiceStoreRegistration,
  buildServiceStoreRegistrationIncarnation, buildServiceTransaction, buildServiceTransitionProof, serviceKeyForTarget,
} from '../../shared/service-lifecycle-envelope.js';
import { canonicalServiceReceipt } from '../src/service-cli.js';
import { exactStopRunningManager } from '../scripts/linux-first-install-exact-stop-evidence.mjs';
import { FIRST_INSTALL_FIXED } from '../../scripts/linux-first-install-stage.mjs';

const G = FIRST_INSTALL_FIXED.generationPath;
const CONTROL = '/var/lib/gjc-remote/service-control';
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

export function floorHistory(roles, base = 700) {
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

export async function firstInstallReportFixture(t, { networkProfile = 'systemd-private', daemonPid = 42001, mutatePeer, mutateStartup,
  legacyJournal = false, legacyApplication = false, intentOverrides, applicationOverrides, spliceHistory = false, pinnedRelease,
  reserveTransaction = 0, commitTransaction = 1, illegalPhase, createEnablementDirectory = false,
  dropins = { trial: 'b'.repeat(64), final: '8'.repeat(64) }, compatibilityFingerprint = 'a'.repeat(64) } = {}) {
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
      treeFingerprint: pinnedRelease?.treeFingerprint ?? releaseInventory.treeFingerprint, bundledNativeManifest: 'f'.repeat(64) },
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
  const finalDropIn = dropins.final;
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
    shawlManifestFingerprint: null, releaseSequence: 15, releaseTreeFingerprint: candidate.release.treeFingerprint, compatibilityFingerprint }, 'linux');
  const transition = buildServiceTransitionProof({ oldFingerprint: old.oldFingerprint, candidateFingerprint: candidateProof.candidateFingerprint,
    expectedBeforeResourceFingerprint: null, expectedAfterResourceFingerprint: resource.platformResourceFingerprint,
    platformResourceFingerprint: resourceFingerprint('absent', dropins.trial), platformState: buildServicePlatformState('linux', 'trial') }, 'linux');
  const final = buildServiceFinalProof({ disposition: 'stable', manifestFingerprint: manifest.manifestFingerprint, resourceProof: resource.resourceProof,
    applicationManifestFingerprint: FIRST_INSTALL_FIXED.applicationFingerprint, shawlManifestFingerprint: null, serviceGeneration: 1, activation: 'enabled' }, 'linux');
  const releaseIdentity = pinnedRelease?.directoryIdentity ?? { ...identity(400, 'service-release-directory', 'uid:0'), mode: 0o40550 };
  const publication = {
    scratchIdentity: { ...identity(401, 'service-staging-directory', 'uid:0'), device: releaseIdentity.device, mode: 0o40700 },
    sourceIdentity: releaseIdentity, destinationRootIdentity: { ...identity(402, 'service-release-directory', 'uid:0'),
      device: releaseIdentity.device, mode: 0o40750 },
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
