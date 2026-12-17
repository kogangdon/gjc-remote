// G004 OFFLINE evidence JOIN. No collector, authorization mechanism or
// install/stop/cleanup action is implemented here. No product receipt is extended.
//
// CLI: verify-reports --candidate DIR --binding FILE --evidence DIR. Candidate
// is ALWAYS re-inspected by the maintained signed-release/closure inspector.
// Binding MUST be supplied by the operator independently of BOTH directories;
// the operator must authenticate its origin and exact bytes independently
// through the trusted guest administrator (outside this code).
// A separate path, owner, digest, schema label or successful comparison does NOT
// authenticate it. Never copy an evidence/candidate-generated binding and call
// it external authority. This module cannot establish that authentication.
//
// Binding v3 contains expected candidate/source/inventory/subjects/closure/effect
// hashes, operator authorization and independent review evidence hashes,
// reviewed/observed copy, launcher, first-exec, live-system and owner commitments,
// collector code hashes, and SHA256/length of EVERY fixed evidence file below.
// Those expectations are not generated or defaulted by this verifier. JSON files
// are canonical without LF; the three public stdout files and ADMIN stdout are
// canonical with one LF. No environment/token contents belong in these reports.
//
// Protected status brackets contain genuine shared-schema native records and
// physical file facts, full chained journal+head, registration and floor history,
// current refs/floor/witness/startup and
// explicit parent+missing-segments observations of absent previous/manual state.
// Each command also retains fresh nonroot management observations of the same
// multi-user.target epoch before/after that invocation, including root install.
// Startup evidence retains the actual trial and pre-enable witness preimages.
// The controller's linux-package-v3 proof is NOT an installed-content hash.
// Retention independently requires before/after physical identities, complete
// installed G inventories, published file hashes and a still-live owned peer.
// Missing facts are BLOCKED, not fabricated PASS. Reported command failures and
// commit/status drift remain OBSERVED_FAILURE even when other evidence is absent.
// CONSISTENT means only byte-consistent with independently SUPPLIED expectations;
// it never means authenticated, approved, actually installed, or safe to execute.
import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open, opendir, realpath } from 'node:fs/promises';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { types } from 'node:util';
import { canonicalJsonBytes, canonicalJsonHash, parseCanonicalJsonBytes, utf8Compare } from '../shared/strict-json.js';
import {
  LINUX_PACKAGE_PROFILE as EVIDENCE_PROFILE, buildServiceSequenceFloor, buildServiceFloorWitness,
  validateServiceStoreRegistration, validateServiceStoreRegistrationIncarnation, validateServiceFloorWitness,
  validateServiceFloorHistoryIntent, validateServiceFloorHistoryState,
  serviceKeyForTarget, validateServiceManifest, validateServiceResourceProof, validateServiceStartupProof,
  validateServiceReferenceRecord, validateServiceJournalHead, validateServiceTransaction, validateServiceSequenceFloor,
  validateLinuxPackageJournalPrefix,
  validateServiceNativeFileFacts, validateServiceNativeIdentity, validateServiceArtifactFileFacts,
} from '../shared/service-lifecycle-envelope.js';
import { validateBundleInventory } from '../shared/deployment-envelope.js';
import { canonicalServiceReceipt, REQUEST_LIMITS } from '../native-control/src/service-cli.js';
import { verifyExactStopEvidence } from '../native-control/scripts/linux-first-install-exact-stop-evidence.mjs';
import { FIRST_INSTALL_FIXED, inspectFirstInstallCandidate } from './linux-first-install-stage.mjs';
import { validateTargetEpochBracket } from './linux-first-install-target-epoch.mjs';

export const FIRST_INSTALL_REPORT_FILES = Object.freeze({
  'commands.json': 64 * 1024,
  'install.stdout': REQUEST_LIMITS.maxBytes + 1,
  'running.stdout': REQUEST_LIMITS.maxBytes + 1,
  'stopped.stdout': REQUEST_LIMITS.maxBytes + 1,
  'protected-running.json': 16 * 1024 * 1024,
  'protected-stopped.json': 16 * 1024 * 1024,
  'startup-witness.json': 1024 * 1024,
  'installer-retirement.json': 256 * 1024,
  'retained-dependencies.json': 64 * 1024 * 1024,
  'exact-stop.json': 1024 * 1024,
  'exact-stop-original.json': 1024 * 1024,
  'exact-stop-dispatch.json': 1024 * 1024,
  'exact-stop-admin.json': 1024 * 1024 + 1,
  'exact-stop-observation.json': 1024 * 1024,
});
const JSON_LIMITS = Object.freeze({ maxBytes: 64 * 1024 * 1024, maxDepth: 64, maxNodes: 2_000_000 });
const BINDING_BYTES = 128 * 1024;
const CONTROL = '/var/lib/gjc-remote/service-control';
const FLOOR = `${CONTROL}/floor`;
const HISTORY = `${FLOOR}/history`;
const STAGING = '/opt/gjc-remote/.staging';
const RELEASES = '/opt/gjc-remote/releases';
const RELEASE = `${RELEASES}/${FIRST_INSTALL_FIXED.archiveSha256}`;
const ENTRY = 'daemon/src/daemon.js';
const G = FIRST_INSTALL_FIXED.generationPath;
const BOOT = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const EMPTY_HASH = createHash('sha256').update(Buffer.alloc(0)).digest('hex');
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
function number(value, min = 0, max = Number.MAX_SAFE_INTEGER) {
  require(Number.isSafeInteger(value) && !Object.is(value, -0) && value >= min && value <= max); return value;
}
function tick(value) {
  require(typeof value === 'string' && /^(?:0|[1-9][0-9]{0,19})$/.test(value)); return BigInt(value);
}
function boot(value) { require(typeof value === 'string' && BOOT.test(value)); }
function namespace(value) {
  exact(value, ['device', 'inode']); tick(value.device); require(tick(value.inode) > 0n);
}
function linuxPath(value) {
  require(typeof value === 'string' && value.startsWith('/') && value.length <= 4096 &&
    !/[\\\x00-\x20\x7f]/.test(value) && (value === '/' || value.slice(1).split('/').every((part) => part && part !== '.' && part !== '..')));
  return value;
}
function parse(bytes, line = false) {
  require(Buffer.isBuffer(bytes) && bytes.length > 0);
  if (line) require(bytes.at(-1) === 0x0a);
  return parseCanonicalJsonBytes(line ? bytes.subarray(0, -1) : bytes, JSON_LIMITS);
}
function publicReceipt(bytes) {
  const receipt = parse(bytes, true);
  require(Buffer.concat([canonicalServiceReceipt(receipt), Buffer.from('\n')]).equals(bytes));
  return receipt;
}
function overlap(a, b) { const path = relative(a, b); return path === '' || path !== '..' && !path.startsWith(`..${sep}`) && !isAbsolute(path); }
function namedPath(value) {
  require(typeof value === 'string' && isAbsolute(value) && resolve(value) === value && !/[\x00-\x1f\x7f]/.test(value));
}
function physicalSame(left, right) {
  return ['dev', 'ino', 'uid', 'gid', 'mode', 'nlink', 'size', 'mtimeNs', 'ctimeNs'].every((key) => left[key] === right[key]);
}
async function privateDirectory(path) {
  namedPath(path);
  require(await realpath(path) === path);
  const st = await lstat(path, { bigint: true });
  require(st.isDirectory() && st.uid === BigInt(process.getuid()) && (st.mode & 0o7777n) === 0o700n);
  return st;
}
async function readPrivate(path, maximum) {
  namedPath(path); require(await realpath(dirname(path)) === dirname(path));
  const named = await lstat(path, { bigint: true });
  require(named.isFile() && named.nlink === 1n && named.uid === BigInt(process.getuid()) &&
    [0o400n, 0o600n].includes(named.mode & 0o7777n) && named.size <= BigInt(maximum));
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = await handle.stat({ bigint: true }); require(physicalSame(named, before));
    const bytes = Buffer.alloc(Number(before.size) + 1); let offset = 0;
    while (offset < bytes.length) {
      const { bytesRead } = await handle.read(bytes, offset, Math.min(65536, bytes.length - offset), offset);
      if (!bytesRead) break; offset += bytesRead;
    }
    require(BigInt(offset) === before.size && physicalSame(before, await handle.stat({ bigint: true })) &&
      physicalSame(before, await lstat(path, { bigint: true })));
    return { bytes: bytes.subarray(0, offset), identity: `${before.dev}:${before.ino}` };
  } finally { await handle.close(); }
}
async function fixedFiles(directory, state) {
  const before = await privateDirectory(directory);
  const listing = await opendir(directory); const names = [];
  try { for await (const entry of listing) { require(names.length < 64); names.push(entry.name); } }
  finally { if (!listing.closed) await listing.close().catch((error) => { if (error.code !== 'ERR_DIR_CLOSED') throw error; }); }
  for (const name of names) if (!Object.hasOwn(FIRST_INSTALL_REPORT_FILES, name)) state.issue('UNDECLARED_EVIDENCE_FILE', 'evidence');
  const files = {};
  for (const [name, limit] of Object.entries(FIRST_INSTALL_REPORT_FILES)) {
    if (!names.includes(name)) { state.issue('MISSING_EVIDENCE', name); continue; }
    try { files[name] = await readPrivate(join(directory, name), limit); }
    catch { state.issue('UNSAFE_OR_UNREADABLE_EVIDENCE', name); }
  }
  require(physicalSame(before, await privateDirectory(directory)));
  require(new Set(Object.values(files).map((value) => value.identity)).size === Object.keys(files).length);
  return files;
}
function checkLaunch(launch, { closure: { osTrust, launcher }, copySha256 }) {
  exact(osTrust, ['profile', 'referenceSha256', 'liveSystemVerified']);
  require(osTrust.profile === 'linux-x64-administered-os-v1' && osTrust.liveSystemVerified === false);
  exact(launcher, ['path', 'sha256', 'byteLength']);
  require(launcher.path === 'native-control/scripts/install-linux.sh');
  number(launcher.byteLength, 1);

  exact(launch, ['profile', 'operatorAuthorizationSha256', 'independentReviewSha256', 'firstExecSha256', 'runtimeClosureSha256',
    'reviewedCopySha256', 'observedCopySha256', 'osProfile', 'referenceSha256', 'launcherSha256',
    'liveSystemResolution', 'liveSystemAssuranceSha256']);
  require(launch.profile === 'direct-reviewed-copy-v1' &&
    launch.reviewedCopySha256 === digest(copySha256) && launch.observedCopySha256 === copySha256 &&
    launch.osProfile === osTrust.profile && launch.referenceSha256 === digest(osTrust.referenceSha256) &&
    launch.launcherSha256 === digest(launcher.sha256) && launch.liveSystemResolution === 'admin-managed-protected');
  // The artifacts alone cannot stand in for consent, review or assurance of
  // protected live resolution. Distinct evidence hashes do not authenticate them.
  const artifacts = [copySha256, launch.launcherSha256, launch.referenceSha256, digest(launch.firstExecSha256), digest(launch.runtimeClosureSha256)];
  const evidence = [launch.operatorAuthorizationSha256, launch.independentReviewSha256, launch.liveSystemAssuranceSha256].map(digest);
  require(new Set(evidence).size === evidence.length && evidence.every((sha256) => !artifacts.includes(sha256)));
}
function checkBinding(binding, candidate, files) {
  // Only the candidate inspector can establish the reviewed controller ABI.
  require(candidate.schemaVersion === 1 && candidate.evidenceProfile === EVIDENCE_PROFILE);
  exact(binding, ['schemaVersion', 'evidenceProfile', 'kind', 'guest', 'generationPath', 'candidateCommitmentSha256', 'sourceCommit',
    'reviewedTreeSha256', 'inventoryWrapperSha256', 'loadSpecificationSha256', 'subjectsSha256', 'closureSha256', 'effectsSha256',
    'applicationManifestFingerprint', 'archiveSha256', 'launch', 'collectors', 'fixtureOwner', 'files']);
  require(binding.schemaVersion === 3 && binding.evidenceProfile === EVIDENCE_PROFILE && binding.kind === 'gjc-first-install-external-report-binding' &&
    binding.guest === FIRST_INSTALL_FIXED.guest && binding.generationPath === G &&
    binding.applicationManifestFingerprint === FIRST_INSTALL_FIXED.applicationFingerprint && binding.archiveSha256 === FIRST_INSTALL_FIXED.archiveSha256);
  for (const key of ['candidateCommitmentSha256', 'reviewedTreeSha256', 'inventoryWrapperSha256', 'loadSpecificationSha256',
    'subjectsSha256', 'closureSha256', 'effectsSha256']) digest(binding[key]);
  require(binding.sourceCommit === candidate.sourceCommit && binding.candidateCommitmentSha256 === candidate.commitmentSha256 &&
    binding.reviewedTreeSha256 === candidate.reviewedTreeSha256 && binding.inventoryWrapperSha256 === candidate.inventoryWrapperSha256 &&
    binding.loadSpecificationSha256 === candidate.loadSpecificationSha256 && binding.subjectsSha256 === jsonHash(candidate.subjects) &&
    binding.closureSha256 === jsonHash(candidate.closure) && binding.effectsSha256 === jsonHash(candidate.effects));
  checkLaunch(binding.launch, candidate);
  exact(binding.collectors, ['commands', 'management', 'daemon', 'peer', 'original', 'adminHelper', 'retirement', 'retention']);
  Object.values(binding.collectors).forEach(digest);
  require(binding.collectors.adminHelper !== binding.collectors.management && binding.collectors.adminHelper !== binding.collectors.daemon &&
    binding.collectors.adminHelper !== binding.collectors.original);
  exact(binding.fixtureOwner, ['identity', 'lifetime', 'commitmentSha256']);
  require(binding.fixtureOwner.identity === 'guest-administrator' && binding.fixtureOwner.identity === candidate.effects.retainedOwner &&
    binding.fixtureOwner.lifetime === 'until-explicit-fixture-disposition');
  digest(binding.fixtureOwner.commitmentSha256);
  exact(binding.files, Object.keys(FIRST_INSTALL_REPORT_FILES));
  for (const [name, item] of Object.entries(binding.files)) {
    exact(item, ['byteLength', 'sha256']); number(item.byteLength, 1, FIRST_INSTALL_REPORT_FILES[name]); digest(item.sha256);
    if (files[name]) require(item.byteLength === files[name].bytes.length && item.sha256 === hash(files[name].bytes));
  }
}
function scope(value, subject) {
  require(value.component === 'daemon' && value.platform === 'linux' && value.architecture === 'x64' &&
    value.serviceKey === subject.serviceKey && value.serviceGeneration === 1);
}
function actor(value, uid, code) {
  exact(value, ['uid', 'codeSha256', 'capabilities', 'tracing']);
  require(value.uid === uid && value.codeSha256 === code && value.capabilities === 'none' && value.tracing === false);
}
function commandObservations(value, candidate, binding, receipts, files, state) {
  exact(value, ['schemaVersion', 'kind', 'guest', 'generationPath', 'bootId', 'collectorSha256', 'launch', 'install', 'running', 'stopped']);
  require(value.schemaVersion === 1 && value.kind === 'gjc-first-install-command-observations' && value.guest === FIRST_INSTALL_FIXED.guest &&
    value.generationPath === G && value.collectorSha256 === binding.collectors.commands && same(value.launch, binding.launch)); boot(value.bootId);
  const managementUid = Number(candidate.subjects.roles.management.value.slice(4));
  for (const [name, operation, uid] of [['install', 'install', 0], ['running', 'status', managementUid], ['stopped', 'status', managementUid]]) {
    const result = exact(value[name], ['argv', 'uid', 'gid', 'pid', 'startTicks', 'startedAtBootNs', 'endedAtBootNs', 'exitCode', 'signal', 'stdoutSha256', 'stderr', 'targetEpochs']);
    require(same(result.argv, ['gjc-remote-service', operation]) && result.uid === uid &&
      result.gid === (name === 'install' ? 0 : candidate.subjects.managementGid));
    number(result.pid, 1, 0x7fffffff); require(tick(result.startTicks) > 0n && tick(result.startedAtBootNs) < tick(result.endedAtBootNs));
    validateTargetEpochBracket(result.targetEpochs, { bootId: value.bootId, uid: managementUid,
      startedAtBootNs: result.startedAtBootNs, endedAtBootNs: result.endedAtBootNs });
    require(result.stdoutSha256 === hash(files[`${name}.stdout`].bytes));
    exact(result.stderr, ['byteLength', 'sha256']); number(result.stderr.byteLength, 0, REQUEST_LIMITS.maxBytes); digest(result.stderr.sha256);
    if (result.exitCode !== 0 || result.signal !== null || receipts[name].status !== 'ok') state.failure('COMMAND_REPORTED_FAILURE', name);
    require(result.exitCode === 0 && result.signal === null && result.stderr.byteLength === 0 && result.stderr.sha256 === EMPTY_HASH);
  }
  require(tick(value.install.endedAtBootNs) < tick(value.running.startedAtBootNs) &&
    tick(value.running.endedAtBootNs) < tick(value.stopped.startedAtBootNs));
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
function protectedSnapshot(snapshot, candidate, binding, expectedBoot) {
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
function unchangedStore(before, after) {
  for (const key of ['records', 'history', 'journalEntries', 'controlRootIdentity']) require(same(before[key], after[key]));
}
function protectedBrackets(value, label, candidate, binding, commands, receipt, state) {
  exact(value, ['schemaVersion', 'evidenceProfile', 'kind', 'before', 'after']);
  require(value.schemaVersion === 3 && value.evidenceProfile === binding.evidenceProfile && value.kind === 'gjc-first-install-protected-bracket');
  const before = protectedSnapshot(value.before, candidate, binding, commands.bootId);
  const after = protectedSnapshot(value.after, candidate, binding, commands.bootId);
  require(tick(value.before.atBootNs) <= tick(commands[label].startedAtBootNs) && tick(commands[label].endedAtBootNs) <= tick(value.after.atBootNs));
  unchangedStore(value.before, value.after);
  for (const key of ['serviceKey', 'serviceGeneration', 'manifestFingerprint', 'resourceProof']) {
    if (receipt.receipt[key] !== before.manifest[key]) state.failure('COMMIT_STATUS_PROOF_MISMATCH', label);
    require(receipt.receipt[key] === before.manifest[key]);
  }
  require(receipt.status === 'ok' && receipt.operation === 'status' && receipt.writes === 0 && receipt.receipt.ownership === 'owned' &&
    receipt.receipt.service === (label === 'running' ? 'running' : 'stopped') && receipt.receipt.activation === 'enabled' &&
    receipt.receipt.recovery === 'clean' && receipt.receipt.tree === 'unknown');
  return { before, after };
}
function retirement(value, binding, commands, original) {
  exact(value, ['schemaVersion', 'kind', 'collectorSha256', 'launchSha256', 'bootId', 'coverage', 'processes', 'retiredAtBootNs']);
  require(value.schemaVersion === 1 && value.kind === 'gjc-first-install-installer-retirement' && value.collectorSha256 === binding.collectors.retirement &&
    value.launchSha256 === jsonHash(binding.launch) && value.bootId === commands.bootId && value.bootId === original.original.bootId);
  exact(value.coverage, ['source', 'fromBootNs', 'toBootNs', 'lostEvents']);
  require(value.coverage.source === 'guest-administrator-owned-process-lifetimes' && value.coverage.lostEvents === 0 &&
    tick(value.coverage.fromBootNs) <= tick(commands.install.startedAtBootNs) && tick(value.coverage.toBootNs) === tick(value.retiredAtBootNs) &&
    tick(commands.install.endedAtBootNs) <= tick(value.retiredAtBootNs) && tick(value.retiredAtBootNs) < tick(commands.running.startedAtBootNs));
  require(Array.isArray(value.processes) && value.processes.length >= 1 && value.processes.length <= 64);
  const unique = new Set(); let installer = 0;
  for (const process of value.processes) {
    exact(process, ['pid', 'startTicks', 'uid', 'exitEvidence', 'exitedAtBootNs']);
    number(process.pid, 1, 0x7fffffff); require(tick(process.startTicks) > 0n); number(process.uid, 0, 0xfffffffe);
    const key = `${process.pid}:${process.startTicks}`; require(!unique.has(key)); unique.add(key);
    require(process.exitEvidence === 'original-pidfd-readable' && tick(process.exitedAtBootNs) <= tick(value.retiredAtBootNs));
    if (process.pid === commands.install.pid && process.startTicks === commands.install.startTicks && process.uid === 0) installer += 1;
  }
  require(installer === 1 && tick(value.retiredAtBootNs) === tick(original.installerRetiredAtBootNs));
}
function witnessProcess(value, original, peer = false) {
  exact(value, ['pid', 'parentPid', 'startTime', 'uid', 'gid', 'groups', 'executable', 'image', 'bootId', 'netns', 'cgroup']);
  number(value.pid, 1, 0x7fffffff); number(value.parentPid, 0, 0x7fffffff); require(tick(value.startTime) > 0n);
  number(value.uid, 1, 0xfffffffe); number(value.gid, 0, 0xfffffffe);
  require(Array.isArray(value.groups) && value.groups.length <= 256 && value.groups.every((group) => Number.isSafeInteger(group) && group >= 0 && group <= 0xfffffffe));
  linuxPath(value.executable); namespace(value.netns); exact(value.cgroup, ['path', 'identity']); linuxPath(value.cgroup.path); namespace(value.cgroup.identity);
  exact(value.image, ['device', 'inode', 'size', 'mode', 'uid', 'gid', 'sha256']);
  tick(value.image.device); require(tick(value.image.inode) > 0n && tick(value.image.size) > 0n); digest(value.image.sha256);
  require(value.image.uid === 0 && (value.image.mode & 0o170000) === 0o100000 && (value.image.mode & 0o7022) === 0 &&
    value.bootId === `linux:${original.bootId}` && same(value.netns, original.networkNamespace));
  if (peer) require(value.cgroup.path === '/sys/fs/cgroup/system.slice/gjc-first-install-registry.service');
  else require(value.pid === original.pid && value.startTime === original.startTicks && value.uid === original.owner.uid &&
    value.gid === original.owner.gid && same([...value.groups].sort((a, b) => a - b), original.owner.groups) &&
    value.executable === original.executable.path && value.image.device === original.executable.device && value.image.inode === original.executable.inode &&
    value.image.sha256 === original.executable.sha256 && value.cgroup.path === `/sys/fs/cgroup${original.cgroup}`);
}
function startupWitness(value, candidate, binding, protectedState, original, finalDropInSha256) {
  exact(value, ['schemaVersion', 'kind', 'collectorSha256', 'peerCollectorSha256', 'trial', 'applicationWitness', 'journalEvidence', 'preEnableWitness', 'preEnableJournalEvidence']);
  require(value.schemaVersion === 1 && value.kind === 'gjc-first-install-startup-observation' &&
    value.collectorSha256 === binding.collectors.daemon && value.peerCollectorSha256 === binding.collectors.peer);
  const { startup, journal, manifest, initial } = protectedState;
  const trial = exact(value.trial, ['unitName', 'bootId', 'boundaryMs', 'preStartCursor', 'invocationId', 'mainPid', 'mainStartTime', 'executable', 'owner',
    'cgroupPath', 'cgroupIdentity', 'treeFingerprint', 'cgroupTreeFingerprint', 'cgroupMemberFingerprint', 'transactionFingerprint', 'resourceFingerprint', 'releaseFingerprint']);
  const unit = `gjc-remote-daemon@${candidate.subjects.serviceKey}.service`;
  require(trial.unitName === unit && trial.bootId === `linux:${original.bootId}` && trial.invocationId === original.invocationId && trial.mainPid === original.pid &&
    trial.mainStartTime === original.startTicks && trial.executable === original.executable.path && trial.owner === `uid:${original.owner.uid}` &&
    trial.cgroupPath === `/sys/fs/cgroup${original.cgroup}` && trial.releaseFingerprint === FIRST_INSTALL_FIXED.applicationFingerprint &&
    trial.resourceFingerprint === initial.transition.platformResourceFingerprint && trial.boundaryMs === startup.startBoundaryMs &&
    journal.some((tx) => tx.transactionFingerprint === trial.transactionFingerprint && tx.phase === 'trial-start-observed' && tx.substep === 'observed'));
  namespace(trial.cgroupIdentity); for (const key of ['treeFingerprint', 'cgroupTreeFingerprint', 'cgroupMemberFingerprint']) digest(trial[key]);
  require(trial.preStartCursor === null || typeof trial.preStartCursor === 'string' && trial.preStartCursor.length <= 2048);
  require(startup.bootFingerprint === jsonHash({ kind: 'linux-boot/v1', bootId: trial.bootId }) &&
    startup.processEpochFingerprint === jsonHash({ kind: 'linux-process-epoch/v1', pid: original.pid, startTime: original.startTicks,
      executable: original.executable.path, owner: `uid:${original.owner.uid}` }) &&
    startup.platformEvidenceFingerprint === jsonHash({ kind: 'linux-platform-evidence/v1', unitName: trial.unitName,
      transactionFingerprint: trial.transactionFingerprint, invocationId: trial.invocationId, mainPid: trial.mainPid,
      cgroupPath: trial.cgroupPath, cgroupIdentity: trial.cgroupIdentity, cgroupTreeFingerprint: trial.cgroupTreeFingerprint,
      cgroupMemberFingerprint: trial.cgroupMemberFingerprint, preStartCursor: trial.preStartCursor }) &&
    startup.applicationEvidenceFingerprint === jsonHash(value.applicationWitness));
  for (const [receipt, evidence, resource] of [[value.applicationWitness, value.journalEvidence, trial.resourceFingerprint],
    [value.preEnableWitness, value.preEnableJournalEvidence, jsonHash({ kind: 'linux-service-resource/v1', component: 'daemon', serviceKey: candidate.subjects.serviceKey,
      botUnitSha256: null, templateSha256: candidate.template.staged.sha256, dropinSha256: finalDropInSha256, enablementLink: 'absent' })]]) {
    exact(receipt, ['schemaVersion', 'kind', 'operationId', 'unitName', 'releaseFingerprint', 'configurationFingerprint', 'transactionFingerprint', 'resourceFingerprint',
      'bootId', 'invocationId', 'originalBoundaryFingerprint', 'journalEvidenceFingerprint', 'daemon', 'peer', 'clientSocket', 'peerSocket',
      'socketGeneration', 'events', 'observedAtNs', 'expiresAtNs']);
    require(receipt.schemaVersion === 1 && receipt.kind === 'gjc-linux-install-application-witness/v1' && receipt.unitName === unit &&
      receipt.releaseFingerprint === FIRST_INSTALL_FIXED.applicationFingerprint && receipt.configurationFingerprint === manifest.configurationFingerprint &&
      receipt.transactionFingerprint === trial.transactionFingerprint && receipt.resourceFingerprint === resource && receipt.bootId === trial.bootId &&
      receipt.invocationId === original.invocationId && receipt.socketGeneration === 1 && receipt.journalEvidenceFingerprint === jsonHash(evidence));
    digest(receipt.operationId); witnessProcess(receipt.daemon, original); witnessProcess(receipt.peer, original, true);
    require(receipt.peer.uid === candidate.subjects.peerUid && receipt.peer.pid !== original.pid);
    for (const socket of [receipt.clientSocket, receipt.peerSocket]) {
      exact(socket, ['localAddress', 'localPort', 'remoteAddress', 'remotePort', 'inode', 'fds']);
      require(socket.localAddress === '127.0.0.1' && socket.remoteAddress === '127.0.0.1'); number(socket.localPort, 1, 65535); number(socket.remotePort, 1, 65535);
      require(tick(socket.inode) > 0n && Array.isArray(socket.fds) && socket.fds.length >= 1 && socket.fds.length <= 16 && socket.fds.every((fd) => Number.isSafeInteger(fd) && fd >= 0));
    }
    require(receipt.clientSocket.remotePort === 13791 && receipt.clientSocket.inode === original.trialSocketInode && receipt.clientSocket.inode !== receipt.peerSocket.inode &&
      receipt.clientSocket.localPort === receipt.peerSocket.remotePort && receipt.clientSocket.remotePort === receipt.peerSocket.localPort);
    exact(receipt.events, ['registeredAtNs', 'registerOkAtNs', 'pingAtNs', 'pongAtNs']);
    // Canonical JSON sorts object keys lexically, not in protocol order.
    const sequence = ['registeredAtNs', 'registerOkAtNs', 'pingAtNs', 'pongAtNs'].map((key) => tick(receipt.events[key]));
    require(sequence.every((at, index) => at > 0n && (index === 0 || at > sequence[index - 1])) &&
      sequence.at(-1) <= tick(receipt.observedAtNs) && tick(receipt.observedAtNs) <= tick(receipt.expiresAtNs) &&
      tick(receipt.expiresAtNs) - sequence[0] <= 60_000_000_000n);
    exact(evidence, ['manager', 'originalBoundary', 'journalRecords']);
    require(same(evidence.originalBoundary, { preStartCursor: trial.preStartCursor, boundaryMs: trial.boundaryMs, bootId: trial.bootId }) &&
      receipt.originalBoundaryFingerprint === jsonHash(evidence.originalBoundary));
    exact(evidence.manager, ['unitName', 'bootId', 'invocationId', 'mainPid', 'activeState', 'subState', 'cgroupPath', 'cgroupIdentity',
      'releaseFingerprint', 'configurationFingerprint', 'resourceFingerprint', 'transactionFingerprint']);
    require(same(evidence.manager, { unitName: unit, bootId: trial.bootId, invocationId: original.invocationId, mainPid: original.pid, activeState: 'active', subState: 'running',
      cgroupPath: trial.cgroupPath, cgroupIdentity: trial.cgroupIdentity, releaseFingerprint: FIRST_INSTALL_FIXED.applicationFingerprint,
      configurationFingerprint: manifest.configurationFingerprint, resourceFingerprint: resource, transactionFingerprint: trial.transactionFingerprint }));
    require(Array.isArray(evidence.journalRecords) && evidence.journalRecords.length >= 1 && evidence.journalRecords.length <= 256);
    const cursors = new Set(); let last = 0n;
    for (const event of evidence.journalRecords) {
      exact(event, ['cursor', 'unitName', 'bootId', 'invocationId', 'pid', 'realtimeMs', 'monotonicUsec']);
      require(typeof event.cursor === 'string' && event.cursor.length >= 1 && event.cursor.length <= 2048 && event.cursor !== trial.preStartCursor && !cursors.has(event.cursor) &&
        event.unitName === unit && event.bootId === trial.bootId && event.invocationId === original.invocationId && event.pid === original.pid &&
        number(event.realtimeMs) >= trial.boundaryMs && tick(event.monotonicUsec) >= last && tick(event.monotonicUsec) * 1000n <= tick(receipt.observedAtNs));
      cursors.add(event.cursor); last = tick(event.monotonicUsec);
    }
  }
  require(value.applicationWitness.operationId === value.preEnableWitness.operationId &&
    same(value.applicationWitness.events, value.preEnableWitness.events) && same(value.applicationWitness.daemon, value.preEnableWitness.daemon) &&
    same(value.applicationWitness.peer, value.preEnableWitness.peer) && same(value.applicationWitness.clientSocket, value.preEnableWitness.clientSocket) &&
    same(value.applicationWitness.peerSocket, value.preEnableWitness.peerSocket) &&
    value.journalEvidence.journalRecords.every((entry) => value.preEnableJournalEvidence.journalRecords.some((actual) => same(actual, entry))));
}
function retention(value, candidate, binding, original, protectedState, commands, stoppedAt) {
  exact(value, ['schemaVersion', 'kind', 'collectorSha256', 'owner', 'snapshots', 'operationCloseout']);
  require(value.schemaVersion === 1 && value.kind === 'gjc-first-install-retained-dependencies' && value.collectorSha256 === binding.collectors.retention && same(value.owner, binding.fixtureOwner));
  require(Array.isArray(value.snapshots) && value.snapshots.length === 2);
  const required = [dirname(G), G, `${G}/controller`, `${G}/system`, '/opt', '/opt/gjc-remote', STAGING, RELEASES, RELEASE, CONTROL,
    '/var/lib/gjc-remote/host-state', candidate.subjects.configuration.workingDirectory, candidate.subjects.configuration.homeDirectory,
    candidate.subjects.configuration.logDirectory, '/etc/gjc-first-install/g003-first-install-v1', '/etc/gjc-remote',
    candidate.subjects.environmentPath].sort(utf8Compare);
  let saved;
  value.snapshots.forEach((snapshot, index) => {
    exact(snapshot, ['atBootNs', 'bootId', 'objects', 'generationInventories', 'publishedRelease', 'daemonArgv', 'peer', 'namespace']);
    require(snapshot.bootId === original.bootId && (index === 0 ? tick(snapshot.atBootNs) <= tick(commands.running.startedAtBootNs) : tick(snapshot.atBootNs) >= tick(stoppedAt)));
    require(Array.isArray(snapshot.objects) && snapshot.objects.length === required.length);
    snapshot.objects.forEach((object, objectIndex) => {
      exact(object, ['path', 'kind', 'device', 'inode', 'uid', 'gid', 'mode', 'securitySha256']);
      require(object.path === required[objectIndex]); namespace({ device: object.device, inode: object.inode }); digest(object.securitySha256);
      number(object.gid, 0, 0xfffffffe); number(object.mode, 0, 0o7777);
      if (object.path === `${G}/controller`) require(object.mode === 0o755);
      if (object.path === dirname(G) || object.path === G || object.path === '/opt') {
        require((object.mode & 0o111) === 0o111);
      }
      if (object.path === STAGING || object.path === RELEASES) require((object.mode & 0o550) === 0o550);
      if (object.path === candidate.subjects.environmentPath) require(object.kind === 'file' && object.uid === 0 && object.mode === 0o600);
      else require(object.kind === 'directory' && (object.mode & 0o7000) === 0 &&
        (object.path === CONTROL || (object.mode & 0o022) === 0) && object.uid ===
        (object.path === CONTROL ? Number(candidate.subjects.roles.management.value.slice(4)) :
          [candidate.subjects.configuration.workingDirectory, candidate.subjects.configuration.homeDirectory, candidate.subjects.configuration.logDirectory, '/var/lib/gjc-remote/host-state'].includes(object.path)
            ? original.owner.uid : 0));
    });
    const release = snapshot.objects.find((object) => object.path === RELEASE);
    const bound = protectedState.references.current.artifacts[0].directoryIdentity;
    require(release.device === bound.device && release.inode === bound.inode && release.securitySha256 === bound.securitySha256 && release.mode === (bound.mode & 0o7777));
    const releases = snapshot.objects.find((object) => object.path === RELEASES);
    const destination = protectedState.destinationRootIdentity;
    require(releases.device === destination.device && releases.inode === destination.inode &&
      releases.securitySha256 === destination.securitySha256 && releases.mode === (destination.mode & 0o7777));
    const root = snapshot.objects.find((object) => object.path === CONTROL);
    require(root.device === protectedState.controlRootIdentity.device && root.inode === protectedState.controlRootIdentity.inode &&
      root.securitySha256 === protectedState.controlRootIdentity.securitySha256 && root.mode === (protectedState.controlRootIdentity.mode & 0o7777));
    exact(snapshot.generationInventories, ['controller', 'system']);
    for (const name of ['controller', 'system']) {
      const tree = snapshot.generationInventories[name]; require(Array.isArray(tree) && tree.length === candidate.tree[name].length);
      tree.forEach((object, treeIndex) => {
        const { device, inode, uid, gid, nlink, securitySha256, ...content } = object;
        require(same(content, candidate.tree[name][treeIndex]) && uid === 0); namespace({ device, inode });
        number(gid, 0, 0xfffffffe); number(nlink, 1, 0x7fffffff); digest(securitySha256);
        require(object.kind === 'directory' || nlink === 1);
      });
    }
    const runtime = snapshot.generationInventories.controller.find((file) => `${G}/controller/${file.path}` === original.executable.path);
    require(runtime && runtime.device === original.executable.device && runtime.inode === original.executable.inode &&
      runtime.sha256 === original.executable.sha256 && runtime.kind === 'file');
    const publication = exact(snapshot.publishedRelease, ['inventory', 'files']);
    validateBundleInventory(publication.inventory, { platform: 'linux' });
    require(publication.inventory.treeFingerprint === candidate.release.treeFingerprint && Array.isArray(publication.files));
    const inventoryBytes = canonicalJsonBytes(publication.inventory, JSON_LIMITS);
    const expectedFiles = [...publication.inventory.payloadEntries, { path: 'bundle-files.json', size: inventoryBytes.length, sha256: hash(inventoryBytes), executablePolicy: 'forbidden' }]
      .sort((left, right) => utf8Compare(left.path, right.path));
    require(publication.files.length === expectedFiles.length);
    publication.files.forEach((file, fileIndex) => {
      exact(file, ['path', 'facts']); const expected = expectedFiles[fileIndex];
      require(file.path === `${RELEASE}/${expected.path}`);
      validateServiceArtifactFileFacts(file.facts, 'linux');
      const { device, inode, mode, owner, securitySha256 } = file.facts;
      const profile = expected.executablePolicy === 'required' ? 'service-release-executable' : 'service-release-file';
      validateServiceNativeIdentity({ kind: 'linux-service-object-v1', profile, device, inode, mode, owner, securitySha256 }, 'linux', profile);
      require(file.facts.sha256 === expected.sha256 && file.facts.size === expected.size);
    });
    require(expectedFiles.some((file) => file.path === ENTRY) && same(snapshot.daemonArgv,
      [candidate.subjects.configuration.runtimePath, `${RELEASE}/${ENTRY}`]));
    witnessProcess(snapshot.peer, original, true); require(snapshot.peer.uid === candidate.subjects.peerUid);
    // Both startup witnesses and both retained peers must be identical. The
    // retained tree above binds inspected Node bytes to the installed inode.
    const node = snapshot.generationInventories.controller.find((file) => file.path === 'runtime/bin/node');
    const { executable, image } = snapshot.peer;
    require(node?.kind === 'file' && (node.mode & 0o111) !== 0 &&
      executable === `${G}/controller/${node.path}` && executable === candidate.subjects.node &&
      image.sha256 === node.sha256 && image.size === String(node.byteLength) && image.mode === (0o100000 | node.mode) &&
      image.device === node.device && image.inode === node.inode && image.uid === node.uid && image.gid === node.gid &&
      (node.device !== runtime.device || node.inode !== runtime.inode));
    const net = exact(snapshot.namespace, ['networkProfile', 'identity', 'guestIdentity', 'interfaces', 'externalRoutes']);
    namespace(net.identity); namespace(net.guestIdentity);
    require(net.networkProfile === candidate.subjects.networkProfile && same(net.identity, original.networkNamespace));
    if (net.networkProfile === 'systemd-private') {
      require(!same(net.identity, net.guestIdentity) && same(net.interfaces, ['lo']) && same(net.externalRoutes, []));
    } else {
      // Guest loopback constrains the socket endpoints, not guest connectivity.
      require(net.networkProfile === 'guest-loopback' && same(net.identity, net.guestIdentity) &&
        net.interfaces === null && net.externalRoutes === null);
    }
    const stable = { objects: snapshot.objects, inventories: snapshot.generationInventories, publication, daemonArgv: snapshot.daemonArgv,
      peer: snapshot.peer, namespace: snapshot.namespace };
    if (saved) require(same(stable, saved)); else saved = stable;
  });
  exact(value.operationCloseout, ['closedDescriptors', 'closedActors', 'unreferencedScratchRemoved', 'retainedObjectsRemoved', 'policyWrites', 'storeWrites']);
  require(value.operationCloseout.closedDescriptors === true && value.operationCloseout.closedActors === true &&
    same(value.operationCloseout.unreferencedScratchRemoved, []) && same(value.operationCloseout.retainedObjectsRemoved, []) &&
    value.operationCloseout.policyWrites === 0 && value.operationCloseout.storeWrites === 0);
}
function resultState() {
  const issues = [], observedFailures = [];
  const add = (list, code, artifact) => { if (!list.some((item) => item.code === code && item.artifact === artifact)) list.push({ code, artifact }); };
  return { issues, observedFailures, issue: (code, artifact) => add(issues, code, artifact), failure: (code, artifact) => add(observedFailures, code, artifact),
    effects: { productWrites: null, adminSignalAttempts: null, adminDelivery: 'unavailable' } };
}
function preserveReportedFailures(data, receipts, state, check) {
  // This pass does not wait for candidate/binding/completeness. A missing
  // unrelated artifact must not erase an explicit canonical failed receipt,
  // nonzero command exit, or contradictory valid committed/status proof.
  const commands = data['commands.json'];
  if (commands) for (const name of ['install', 'running', 'stopped']) check('commands.json', () => {
      require(commands.schemaVersion === 1 && commands.kind === 'gjc-first-install-command-observations');
      const command = commands[name]; require(command && typeof command === 'object');
      require(command.exitCode === null || Number.isSafeInteger(command.exitCode) && command.exitCode >= 0 && command.exitCode <= 255);
      require(command.signal === null || typeof command.signal === 'string' && /^SIG[A-Z0-9]{1,16}$/.test(command.signal));
      if (command.exitCode !== 0 || command.signal !== null) state.failure('COMMAND_REPORTED_FAILURE', name);
  });
  for (const name of ['running', 'stopped']) {
    const bracket = data[`protected-${name}.json`]; if (!bracket) continue;
    for (const side of ['before', 'after']) check(`protected-${name}.json`, () => {
      const snapshot = bracket[side]; require(snapshot && typeof snapshot === 'object');
      const manifest = snapshot.records?.manifest?.value, resource = snapshot.records?.resource?.value;
      validateServiceManifest(manifest); validateServiceResourceProof(resource);
      if (manifest.resourceProof !== resource.resourceProof || manifest.serviceGeneration !== resource.serviceGeneration) {
        state.failure('COMMITTED_METADATA_PROOF_MISMATCH', name);
      }
      const receipt = receipts[name];
      if (receipt?.status === 'ok') for (const key of ['serviceKey', 'serviceGeneration', 'manifestFingerprint', 'resourceProof']) {
        if (receipt.receipt[key] !== manifest[key]) state.failure('COMMIT_STATUS_PROOF_MISMATCH', name);
      }
      const journal = snapshot.journalEntries;
      if (Array.isArray(journal) && journal.length) {
        const initial = journal[0].value; validateServiceTransaction(initial);
        const last = journal.at(-1).value; validateServiceTransaction(last);
        if (last.phase !== 'committed' || last.substep !== 'observed') state.failure('INSTALL_NOT_COMMITTED', name);
        if (receipts.install?.status === 'ok' && (receipts.install.receipt.transactionId !== initial.transactionId ||
          receipts.install.receipt.transactionFingerprint !== initial.transactionFingerprint)) state.failure('INSTALL_TRANSACTION_PROOF_MISMATCH', name);
      }
    });
  }
}

/** Read-only JOIN. The supplied binding is an EXPECTATION, not authenticated
 * authority. No option can skip candidate inspection or inject a PASS callback. */
export async function verifyFirstInstallReports(input) {
  const state = resultState(); let inspected; let external; let files = {}; let bindingSha256 = null;
  const check = (artifact, callback) => { try { return callback(); } catch { state.issue('INVALID_OR_MISMATCHED_EVIDENCE', artifact); return undefined; } };
  try {
    exact(input, ['candidate', 'binding', 'evidence']); for (const path of Object.values(input)) namedPath(path);
    require(!overlap(input.candidate, input.evidence) && !overlap(input.evidence, input.candidate) &&
      !overlap(input.candidate, input.binding) && !overlap(input.evidence, input.binding));
    require(process.platform === 'linux' && typeof process.getuid === 'function' && process.getuid() !== 0 && process.getuid() === process.geteuid() && process.getgid() === process.getegid());
    try { await privateDirectory(dirname(input.binding)); const read = await readPrivate(input.binding, BINDING_BYTES); external = parse(read.bytes); bindingSha256 = hash(read.bytes); }
    catch { state.issue('EXTERNAL_BINDING_UNAVAILABLE', 'binding'); }
    try { files = await fixedFiles(input.evidence, state); }
    catch { state.issue('UNSAFE_EVIDENCE_DIRECTORY', 'evidence'); }
    try { inspected = await inspectFirstInstallCandidate({ candidate: input.candidate }); }
    catch { state.issue('CANDIDATE_INSPECTION_BLOCKED', 'candidate'); }
  } catch { state.issue('INVALID_OR_UNSAFE_INPUT_PATHS', 'inputs'); }
  const receipts = {};
  for (const name of ['install', 'running', 'stopped']) {
    if (!files[`${name}.stdout`]) continue;
    const receipt = check(`${name}.stdout`, () => publicReceipt(files[`${name}.stdout`].bytes));
    if (!receipt) continue; receipts[name] = receipt;
    if (receipt.operation !== (name === 'install' ? 'install' : 'status') || receipt.status !== 'ok') state.failure('COMMAND_REPORTED_FAILURE', name);
    if (name === 'install') {
      state.effects.productWrites = receipt.writes;
      if (receipt.status === 'ok' && (receipt.writes <= 0 || receipt.receipt.writes !== receipt.writes || receipt.receipt.serviceGeneration !== 1)) state.failure('INSTALL_EFFECT_OR_GENERATION_MISMATCH', name);
    } else if (receipt.status === 'ok' && (receipt.receipt.ownership === 'foreign' ||
      ['running', 'stopped'].includes(receipt.receipt.service) && receipt.receipt.service !== name)) {
      state.failure('COMMAND_STATUS_RESULT_MISMATCH', name);
    }
  }
  const data = {};
  for (const [name, read] of Object.entries(files)) if (!name.endsWith('.stdout')) data[name] = check(name, () => parse(read.bytes, name === 'exact-stop-admin.json'));
  preserveReportedFailures(data, receipts, state, check);
  if (data['exact-stop-admin.json']) check('exact-stop-admin.json', () => {
    const admin = data['exact-stop-admin.json']; require(admin.schema === 'exact-stop-admin/v1' && admin.scope === 'ADMIN');
    state.effects.adminSignalAttempts = number(admin.signalAttempts, 0, 1);
    require(['blocked', 'delivered', 'esrch', 'failed'].includes(admin.outcome)); state.effects.adminDelivery = admin.outcome;
    if (admin.outcome === 'esrch' || admin.outcome === 'failed') state.failure('ADMIN_REPORTED_DELIVERY_FAILURE', 'exact-stop-admin.json');
  });
  if (inspected && external) check('binding', () => checkBinding(external, inspected, files));
  const ready = inspected && external && Object.keys(files).length === Object.keys(FIRST_INSTALL_REPORT_FILES).length &&
    Object.keys(receipts).length === 3 && Object.values(data).every(Boolean);
  if (ready) check('report-join', () => {
    // No field from an uninspected object upgrades candidate approval.
    require(inspected.approved === false && inspected.kind === 'gjc-first-install-unapproved-candidate' && same(inspected.fixed, FIRST_INSTALL_FIXED));
    const subject = inspected.subjects; require(subject.hostId === 'gjc-first-install-daemon' && subject.serviceKey === serviceKeyForTarget(subject.target));
    require(!Object.hasOwn(subject, 'networkNamespace') && inspected.template.networkProfile === subject.networkProfile);
    checkBinding(external, inspected, files);
    const commands = data['commands.json']; commandObservations(commands, inspected, external, receipts, files, state);
    const running = protectedBrackets(data['protected-running.json'], 'running', inspected, external, commands, receipts.running, state);
    const stopped = protectedBrackets(data['protected-stopped.json'], 'stopped', inspected, external, commands, receipts.stopped, state);
    const committed = running.before;
    unchangedStore(data['protected-running.json'].before, data['protected-stopped.json'].after);
    require(receipts.install.status === 'ok' && receipts.install.operation === 'install' && receipts.install.writes > 0 &&
      receipts.install.receipt.writes === receipts.install.writes && receipts.install.receipt.serviceGeneration === 1 &&
      receipts.install.receipt.transactionId === committed.initial.transactionId &&
      // Product success anchors the initial prepared transaction, NOT the later
      // committed record's phase-specific fingerprint.
      receipts.install.receipt.transactionFingerprint === committed.initial.transactionFingerprint);
    const original = data['exact-stop-original.json'];
    require(same(original.manifest, committed.manifest) && same(original.resource, committed.resource) &&
      same(original.runningStatus, receipts.running) && original.original.serviceKey === subject.serviceKey &&
      original.original.serviceGeneration === 1 && original.original.applicationManifestFingerprint === FIRST_INSTALL_FIXED.applicationFingerprint &&
      original.installerRetirementSha256 === hash(files['installer-retirement.json'].bytes));
    retirement(data['installer-retirement.json'], external, commands, original);
    require(tick(data['protected-running.json'].before.atBootNs) >= tick(data['installer-retirement.json'].retiredAtBootNs) &&
      tick(original.observedAtBootNs) >= tick(commands.running.endedAtBootNs));
    const policy = original.policy;
    require(policy.template.sha256 === inspected.template.staged.sha256 && committed.resource.platformResourceFingerprint === jsonHash({
      kind: 'linux-service-resource/v1', component: 'daemon', serviceKey: subject.serviceKey, botUnitSha256: null,
      templateSha256: policy.template.sha256, dropinSha256: policy.dropIn.sha256, enablementLink: 'owned' }));
    startupWitness(data['startup-witness.json'], inspected, external, committed, original.original, policy.dropIn.sha256);
    const exactStop = verifyExactStopEvidence({ permitBytes: files['exact-stop.json'].bytes, originalBytes: files['exact-stop-original.json'].bytes,
      dispatchBytes: files['exact-stop-dispatch.json'].bytes, adminBytes: files['exact-stop-admin.json'].bytes,
      observationBytes: files['exact-stop-observation.json'].bytes, stoppedStdout: files['stopped.stdout'].bytes }, {
      commitmentSha256: inspected.commitmentSha256, helperSha256: external.collectors.adminHelper, originalCollectorSha256: external.collectors.original,
      managementCollectorSha256: external.collectors.management, daemonCollectorSha256: external.collectors.daemon });
    require(exactStop.consistent === true && tick(data['exact-stop-admin.json'].dispatchAtBootNs) > tick(commands.running.endedAtBootNs));
    require(same(data['exact-stop-observation.json'].stoppedStatus, { ...data['exact-stop-observation.json'].stoppedStatus,
      startedAtBootNs: commands.stopped.startedAtBootNs, endedAtBootNs: commands.stopped.endedAtBootNs }));
    retention(data['retained-dependencies.json'], inspected, external, original.original, { ...committed, controlRootIdentity: data['protected-running.json'].before.controlRootIdentity },
      commands, data['protected-stopped.json'].after.atBootNs);
    require(same(data['retained-dependencies.json'].snapshots[0].peer, data['startup-witness.json'].applicationWitness.peer));
    require(same(committed.manifest, stopped.after.manifest));
  });
  if (!ready) state.issue('REQUIRED_REPORT_JOIN_UNAVAILABLE', 'report-join');
  const consistent = state.observedFailures.length === 0 && state.issues.length === 0;
  return Object.freeze({ schemaVersion: 3, kind: 'gjc-first-install-report-byte-consistency', scope: 'offline-byte-consistency',
    evidenceProfile: consistent ? EVIDENCE_PROFILE : null,
    status: state.observedFailures.length ? 'OBSERVED_FAILURE' : state.issues.length ? 'BLOCKED' : 'CONSISTENT',
    byteConsistency: consistent, externalBindingAuthenticated: false,
    approval: 'not-granted', rootDispatch: false, stopDispatch: false, liveGuestWrites: false,
    guest: FIRST_INSTALL_FIXED.guest, generationPath: G, applicationManifestFingerprint: FIRST_INSTALL_FIXED.applicationFingerprint,
    candidateCommitmentSha256: inspected?.commitmentSha256 ?? null, suppliedBindingSha256: bindingSha256,
    effects: state.effects, observedFailures: state.observedFailures, issues: state.issues,
    authenticationRequired: 'Operator must independently authenticate binding origin and exact bytes with the trusted guest administrator; path separation and byte consistency do not authenticate evidence or authorize installation.' });
}
