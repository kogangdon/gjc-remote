import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  WINDOWS_SERVICE_CONTROLLER_LIMITS,
  WINDOWS_SERVICE_ERROR_CODES,
  buildWindowsShawlArgv,
  createWindowsServiceController,
  serializeWindowsCommandLine,
  windowsServiceLaunchFingerprint,
  windowsServiceName,
  windowsServiceResourceFingerprint,
} from '../src/service-windows.js';
import {
  buildServiceCandidateProof,
  buildServiceFinalProof,
  buildServiceManifest,
  buildServiceOldProof,
  buildServicePlatformState,
  buildServiceResourceProof,
  buildServiceStartupProof,
  buildServiceTransaction,
  buildServiceTransitionProof,
  serviceConfigurationFingerprint,
  serviceRolesFingerprint,
  validateServiceStartupProof,
  validateServiceTrialBoundarySuccessor,
} from '@gjc-remote/shared/service-lifecycle-envelope';
import { createServiceStartupObserver } from '../src/service-startup-observer.js';
import {
  hash,
  hex,
  roles,
  botConfiguration,
  daemonConfiguration,
  shawl,
  release,
  daemonKey,
  launchFor,
  serviceResourceDescriptor,
  FakeWindowsNative,
  win32ConfigFingerprint,
} from '../test-fixtures/service-windows-model.mjs';

function sessionFixture(transaction, references = { present: false, value: null }) {
  const state = { entries: [transaction], proof: null, boundary: null };
  // This is an independently bound guard double, NOT ServiceStore. The real
  // store-method tests live in service-store.test.js; no native host is used.
  const metadata = serviceMetadataFor(transaction);
  return {
    platform: 'win32', architecture: 'x64', component: transaction.component, serviceKey: transaction.serviceKey,
    readJournal: () => ({ entries: [...state.entries], pending: state.pending ?? null }), appendJournal: (entry) => { state.entries.push(entry); },
    readStartupProof: () => state.proof === null ? { present: false, value: null } : { present: true, value: state.proof },
    publishStartupProof: (proof, prior) => {
      validateServiceStartupProof(proof);
      const head = state.entries.at(-1);
      const boundary = state.boundary;
      const refuse = (code, reason) => { const error = new Error(reason); Object.assign(error, { code, reason }); throw error; };
      if ((prior?.present ? prior.value.startupProof : null) !== (state.proof?.startupProof ?? null)) refuse('SERVICE_STALE', 'startup-proof-cas');
      if (proof.component !== transaction.component || proof.serviceKey !== transaction.serviceKey ||
          proof.platform !== transaction.platform || proof.architecture !== transaction.architecture ||
          proof.transactionId !== head.transactionId || proof.serviceGeneration !== head.serviceGeneration ||
          proof.applicationManifestFingerprint !== metadata.resource.applicationManifestFingerprint ||
          proof.resourceProof !== metadata.resource.resourceProof ||
          proof.resourceProof !== head.final.resourceProof) refuse('SERVICE_SCOPE_MISMATCH', 'startup-proof-resource-domain');
      if (boundary === null || boundary.phase !== 'observed' ||
          proof.clockKind !== 'windows-boot-tick' ||
          proof.boundaryFingerprint !== boundary.boundaryFingerprint ||
          proof.bootFingerprint !== boundary.bootFingerprint ||
          proof.deadlineTickMs !== boundary.deadlineTickMs ||
          proof.observedTickMs < boundary.lastTickMs ||
          proof.observedTickMs > boundary.deadlineTickMs) refuse('SERVICE_SCOPE_MISMATCH', 'startup-proof-boundary');
      state.proof = proof;
    }, readReferences: () => references,
    readTrialBoundary: () => state.boundary === null ? { present: false, value: null } : { present: true, value: state.boundary },
    publishTrialBoundary: (boundary, prior) => {
      // Mirror the store CAS: the caller's prior receipt must be the current
      // head, and a revision must be a validated successor.
      if ((prior?.present ? prior.value.boundaryFingerprint : null) !== (state.boundary?.boundaryFingerprint ?? null)) { const error = new Error('boundary CAS'); error.code = 'SERVICE_STALE'; throw error; }
      if (state.boundary !== null) validateServiceTrialBoundarySuccessor(state.boundary, boundary);
      state.boundary = boundary;
    },
    state,
  };
}

const expectedStateFor = (component) => component === 'bot' ? { expectedHostSetFingerprint: hex('8'), expectedHostCount: 2 } : { targetFingerprint: hex('9') };
// Production shape: the entrypoint injects a factory that binds the canonical
// startup observer to the service controller's protected trial observation.
const observeWith = (component = 'bot') => (trialObservation) => createServiceStartupObserver({ trialObservation, expectedState: expectedStateFor(component) }).observeApplication;

function serviceMetadataFor(transaction) {
  const { component, serviceKey, architecture, operation, serviceGeneration, transactionId, transactionNonce } = transaction;
  const configuration = component === 'bot' ? botConfiguration : daemonConfiguration;
  const configurationFingerprint = serviceConfigurationFingerprint(configuration, { component, platform: 'win32' });
  const rolesFingerprint = serviceRolesFingerprint(roles, 'win32');
  const platformState = buildServicePlatformState('win32', 'final');
  const resource = buildServiceResourceProof({
    serviceKey, component, platform: 'win32', architecture, operation, serviceGeneration,
    applicationManifestFingerprint: transaction.candidate.applicationManifestFingerprint,
    shawlManifestFingerprint: transaction.candidate.shawlManifestFingerprint,
    configurationFingerprint, rolesFingerprint, transactionId, transactionNonce,
    predecessorResourceProof: transaction.old.resourceProof,
    platformResourceFingerprint: transaction.transition.expectedAfterResourceFingerprint, platformState,
  });
  const manifest = buildServiceManifest({
    serviceKey, component, platform: 'win32', architecture, serviceGeneration,
    applicationManifestFingerprint: resource.applicationManifestFingerprint,
    shawlManifestFingerprint: resource.shawlManifestFingerprint,
    predecessorManifestFingerprint: transaction.old.manifestFingerprint,
    configuration, configurationFingerprint, roles, rolesFingerprint,
    resourceProof: resource.resourceProof, platformState,
  });
  return { resource, manifest };
}

function transactionFixture({ component = 'bot', serviceKey = 'bot', applicationManifestFingerprint = hex('d'), expectedAfterResourceFingerprint = undefined, shawlManifestFingerprint = shawl.manifestFingerprint } = {}) {
  const old = buildServiceOldProof({ disposition: 'absent', manifestFingerprint: null, resourceProof: null, applicationManifestFingerprint: null, shawlManifestFingerprint: null, serviceGeneration: 0, activation: 'disabled-not-startable' }, 'win32');
  const candidate = buildServiceCandidateProof({ disposition: 'release', applicationManifestFingerprint, shawlManifestFingerprint, releaseSequence: 1, releaseTreeFingerprint: hex('e'), compatibilityFingerprint: hex('f') }, 'win32');
  const configuration = component === 'bot' ? botConfiguration : daemonConfiguration;
  const launch = launchFor(component, serviceKey, configuration,
    component === 'bot' ? release(applicationManifestFingerprint).entrypointPath : `C:\\ProgramData\\GJC\\releases\\current\\daemon.js`);
  const resource = windowsServiceResourceFingerprint(serviceResourceDescriptor(
    component, serviceKey, launch, applicationManifestFingerprint, 'trial', configuration));
  const finalResource = windowsServiceResourceFingerprint(serviceResourceDescriptor(
    component, serviceKey, launch, applicationManifestFingerprint, 'final', configuration));
  const transition = buildServiceTransitionProof({ oldFingerprint: old.oldFingerprint, candidateFingerprint: candidate.candidateFingerprint, expectedBeforeResourceFingerprint: null, expectedAfterResourceFingerprint: expectedAfterResourceFingerprint === undefined ? finalResource : expectedAfterResourceFingerprint, platformResourceFingerprint: resource, platformState: buildServicePlatformState('win32', 'trial') }, 'win32');
  const identity = { transactionId: `tx-${serviceKey.slice(0, 8)}`, transactionNonce: '1'.repeat(32), operation: 'install', component, serviceKey, platform: 'win32', architecture: 'x64', serviceGeneration: 1, old, candidate, transition };
  const metadata = serviceMetadataFor(identity);
  const final = buildServiceFinalProof({ disposition: 'stable', manifestFingerprint: metadata.manifest.manifestFingerprint, resourceProof: metadata.resource.resourceProof, applicationManifestFingerprint, shawlManifestFingerprint, serviceGeneration: 1, activation: 'enabled' }, 'win32');
  const fields = { ...identity, final };
  const prepared = buildServiceTransaction({ ...fields, phase: 'prepared', substep: 'none', previousJournalFingerprint: null });
  return buildServiceTransaction({ ...fields, phase: 'transition-marker-intent', substep: 'observed', previousJournalFingerprint: prepared.transactionFingerprint });
}

function detachedUninstallTransaction(resourceFingerprint) {
  const metadata = serviceMetadataFor({ ...transactionFixture(), transition: { expectedAfterResourceFingerprint: resourceFingerprint } });
  const old = buildServiceOldProof({ disposition: 'stable', manifestFingerprint: metadata.manifest.manifestFingerprint, resourceProof: metadata.resource.resourceProof, applicationManifestFingerprint: hex('d'), shawlManifestFingerprint: shawl.manifestFingerprint, serviceGeneration: 1, activation: 'enabled' }, 'win32');
  const candidate = buildServiceCandidateProof({ disposition: 'none', applicationManifestFingerprint: null, shawlManifestFingerprint: null, releaseSequence: 0, releaseTreeFingerprint: null, compatibilityFingerprint: null }, 'win32');
  const transition = buildServiceTransitionProof({ oldFingerprint: old.oldFingerprint, candidateFingerprint: candidate.candidateFingerprint, expectedBeforeResourceFingerprint: resourceFingerprint, expectedAfterResourceFingerprint: null, platformResourceFingerprint: resourceFingerprint, platformState: buildServicePlatformState('win32', 'trial') }, 'win32');
  const final = buildServiceFinalProof({ disposition: 'absent', manifestFingerprint: null, resourceProof: null, applicationManifestFingerprint: null, shawlManifestFingerprint: null, serviceGeneration: 0, activation: 'disabled-not-startable' }, 'win32');
  const fields = { transactionId: 'tx-detached', transactionNonce: '2'.repeat(32), operation: 'uninstall', component: 'bot', serviceKey: 'bot', platform: 'win32', architecture: 'x64', serviceGeneration: 2, old, candidate, transition, final };
  const prepared = buildServiceTransaction({ ...fields, phase: 'prepared', substep: 'none', previousJournalFingerprint: hex('0') });
  return buildServiceTransaction({ ...fields, phase: 'trial-start-observed', substep: 'observed', previousJournalFingerprint: prepared.transactionFingerprint });
}

function fixture(options = {}) {
  const component = options.component ?? 'bot'; const serviceKey = options.serviceKey ?? (component === 'bot' ? 'bot' : daemonKey);
  const configuration = options.configuration ?? (component === 'bot' ? botConfiguration : daemonConfiguration);
  const transaction = options.transaction ?? transactionFixture({ component, serviceKey, applicationManifestFingerprint: options.applicationManifestFingerprint });
  const native = new FakeWindowsNative({ component, serviceKey, configuration, existing: options.existing ?? null, stopPending: options.stopPending ?? false, stopPendingPolls: options.stopPendingPolls ?? 0, stopAckWrites: options.stopAckWrites ?? 1, mutateOnMutateOpen: options.mutateOnMutateOpen ?? false });
  const session = sessionFixture(transaction, options.references);
  let now = 1_000_000;
  const launch = launchFor(component, serviceKey, configuration, options.entrypointPath ?? (component === 'bot' ? release().entrypointPath : 'C:\\ProgramData\\GJC\\releases\\current\\daemon.js'));
  const serviceController = createWindowsServiceController({ native: native.facade, session, roles, configuration, launch, shawl, servicePassword: options.servicePassword, servicePasswordRequired: options.servicePasswordRequired, clock: () => now, sleep: async (ms) => { now += ms; } });
  return { serviceController, native, session, transaction, advance: (ms) => { now += ms; } };
}

function freshServiceController(f, { component = f.session.component, serviceKey = f.session.serviceKey, configuration = component === 'bot' ? botConfiguration : daemonConfiguration, applicationManifestFingerprint = hex('d'), entrypointPath = 'C:\\ProgramData\\GJC\\releases\\current\\bot.js' } = {}) {
  const launch = launchFor(component, serviceKey, configuration, entrypointPath);
  return createWindowsServiceController({ native: f.native.facade, session: f.session, roles, configuration, launch, shawl, clock: () => 1_000_000, sleep: async () => {} });
}

// All tests below use only the injected fake facade. No SCM, services, files, or native platform state are touched.
test('C1 suppressed publication accepts distinct planner trial and final resource identities', () => {
  const f = fixture();
  const trial = f.serviceController.planResource({ phase: 'trial', applicationManifestFingerprint: hex('d') });
  const final = f.serviceController.planResource({ phase: 'final', applicationManifestFingerprint: hex('d') });
  assert.notEqual(trial.resourceFingerprint, final.resourceFingerprint);
  assert.equal(trial.resourceDescriptor.startType, 'demand');
  assert.equal(final.resourceDescriptor.startType, 'auto');
  const transaction = transactionFixture({ expectedAfterResourceFingerprint: final.resourceFingerprint });
  assert.equal(transaction.transition.platformResourceFingerprint, trial.resourceFingerprint);
  f.session.state.entries = [transaction];
  const published = f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  assert.equal(published.resourceFingerprint, trial.resourceFingerprint);
  assert.equal(published.platformPhase, 'trial');
  assert.equal(f.native.service.startType, 'demand');
  assert.equal(f.native.service.failurePolicy, 'none');
});

test('C1 distinct final identity does not bypass wrong trial identity or absent-resource CAS', () => {
  for (const wrongTrial of [true, false]) {
    const f = fixture();
    const final = f.serviceController.planResource({ phase: 'final', applicationManifestFingerprint: hex('d') });
    const transaction = transactionFixture({ expectedAfterResourceFingerprint: final.resourceFingerprint });
    const transition = buildServiceTransitionProof({ oldFingerprint: transaction.old.oldFingerprint, candidateFingerprint: transaction.candidate.candidateFingerprint,
      expectedBeforeResourceFingerprint: null, expectedAfterResourceFingerprint: final.resourceFingerprint,
      platformResourceFingerprint: wrongTrial ? hex('0') : transaction.transition.platformResourceFingerprint,
      platformState: buildServicePlatformState('win32', 'trial') }, 'win32');
    f.session.state.entries = [buildServiceTransaction({ ...transaction, transition })];
    assert.throws(() => f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: wrongTrial ? null : hex('1') }),
      (error) => error.code === (wrongTrial ? 'SERVICE_STALE' : 'SERVICE_MANUAL_CLEANUP') && error.reason === (wrongTrial ? 'resource-drift' : 'recreated-resource'));
    assert.equal(f.serviceController.writes, 0);
    assert.equal(f.native.service, null);
  }
});

test('C1 suppressed publication refuses a wrong final identity despite a valid trial identity', () => {
  const f = fixture({ transaction: transactionFixture({ expectedAfterResourceFingerprint: hex('0') }) });
  const trial = f.serviceController.planResource({ phase: 'trial', applicationManifestFingerprint: hex('d') });
  assert.equal(trial.resourceFingerprint, f.transaction.transition.platformResourceFingerprint);
  assert.throws(() => f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null }),
    (error) => error.code === 'SERVICE_STALE' && error.reason === 'resource-drift');
  assert.equal(f.serviceController.writes, 0);
  assert.equal(f.native.service, null);
});

test('C2 publication separates authenticated Shawl manifest identity from executable digest', () => {
  const manifestFingerprint = hex('7');
  const f = fixture({ transaction: transactionFixture({ shawlManifestFingerprint: manifestFingerprint }) });
  const launch = launchFor();
  assert.notEqual(manifestFingerprint, launch.supervisorSha256);
  const serviceController = createWindowsServiceController({ native: f.native.facade, session: f.session, roles, configuration: botConfiguration, launch,
    shawl: { ...shawl, manifestFingerprint }, clock: () => 1_000_000, sleep: async () => {} });
  const published = serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  assert.equal(published.platformPhase, 'trial');
  assert.equal(f.native.service.binaryPath, serializeWindowsCommandLine(buildWindowsShawlArgv({ component: 'bot', serviceKey: 'bot', launch })));
});

test('C2 publication rejects wrong Shawl manifest even when executable digest matches', () => {
  const f = fixture({ transaction: transactionFixture({ shawlManifestFingerprint: hex('7') }) });
  const serviceController = createWindowsServiceController({ native: f.native.facade, session: f.session, roles, configuration: botConfiguration, launch: launchFor(),
    shawl: { ...shawl, manifestFingerprint: hex('8') }, clock: () => 1_000_000, sleep: async () => {} });
  assert.throws(() => serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null }),
    (error) => error.code === 'SERVICE_STALE' && error.reason === 'resource-drift');
  assert.equal(serviceController.writes, 0);
  assert.equal(f.native.service, null);
});

test('C2 executable-only authority is rejected at construction before native effects', () => {
  const f = fixture({ transaction: transactionFixture({ shawlManifestFingerprint: hex('7') }) });
  const { manifestFingerprint, ...executableOnly } = shawl;
  assert.equal(manifestFingerprint, hex('7'));
  const before = f.native.calls.length;
  assert.throws(() => createWindowsServiceController({ native: f.native.facade, session: f.session, roles, configuration: botConfiguration, launch: launchFor(),
    shawl: executableOnly, clock: () => 1_000_000, sleep: async () => {} }),
    (error) => error.code === 'SERVICE_INVALID' && error.operation === 'create_windows_service_driver' && error.writes === 0);
  assert.equal(f.native.calls.length, before);
  assert.equal(f.serviceController.writes, 0);
});

test('opaque store locks are not service controller authority and lock-free resource planning is write-free', () => {
  const f = fixture();
  const opaqueLocks = Object.freeze({
    artifact: Object.freeze({}),
    sharedTemplate: Object.freeze({}),
    serviceKey: Object.freeze({}),
  });
  assert.ok(Object.values(opaqueLocks).every((handle) => typeof handle === 'object' && Reflect.ownKeys(handle).length === 0));
  const launch = launchFor('bot', 'bot', botConfiguration, release().entrypointPath);
  const options = {
    native: f.native.facade, session: f.session, roles, configuration: botConfiguration, launch, shawl,
    clock: () => 1_000_000, sleep: async () => {},
  };
  const callsBeforeRejectedLockInput = f.native.calls.length;
  for (const locks of [{}, opaqueLocks]) {
    assert.throws(() => createWindowsServiceController({ ...options, locks }), (error) =>
      error.code === 'SERVICE_INVALID' && error.operation === 'create_windows_service_driver' && error.writes === 0);
  }
  assert.equal(f.native.calls.length, callsBeforeRejectedLockInput, 'neither arbitrary bags nor opaque handles bypass session authority');
  const serviceController = createWindowsServiceController(options);
  const plan = serviceController.planResource({ phase: 'trial', applicationManifestFingerprint: hex('d') });
  assert.equal(plan.resourceDescriptor.startType, 'demand');
  assert.equal(plan.resourceDescriptor.failurePolicy, 'none');
  assert.equal(serviceController.writes, 0);
  assert.deepEqual(f.native.calls.filter(([name]) => name === 'plan_win32_service_resource').map(([name]) => name), ['plan_win32_service_resource']);
});

test('projected Windows facade uses public arities and injects roles exactly once', () => {
  const f = fixture();
  assert.equal(f.native.facade.open_win32_service.length, 3);
  assert.equal(f.native.facade.plan_win32_service_resource.length, 5);
  assert.equal(f.native.facade.create_win32_service_disabled.length, 4);
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  const open = f.native.calls.find(([name]) => name === 'open_win32_service');
  const plan = f.native.calls.find(([name]) => name === 'plan_win32_service_resource');
  const create = f.native.calls.find(([name]) => name === 'create_win32_service_disabled');
  assert.equal(open.length - 1, 4);
  assert.equal(plan.length - 1, 6);
  assert.equal(create.length - 1, 5);
  assert.equal(open[1], 'GJCRemoteBot');
  assert.equal(open[2], 'bot');
  assert.deepEqual(open[3], roles);
  assert.equal(open[4], 'query');
  assert.equal(plan[1], 'GJCRemoteBot');
  assert.equal(plan[2], 'bot');
  assert.equal(plan[5], 'trial');
  assert.deepEqual(plan[6], roles);
  assert.equal(create[1], 'GJCRemoteBot');
  assert.equal(create[2], 'bot');
  assert.deepEqual(create.at(-1), roles);
});

test('Windows service names and exact Shawl argv cover bot and daemon policy', () => {
  assert.equal(windowsServiceName('bot', 'bot'), 'GJCRemoteBot');
  assert.equal(windowsServiceName('daemon', daemonKey), `GJCRemoteDaemon-${daemonKey}`);
  const botLaunch = launchFor('bot', 'bot', botConfiguration);
  const bot = buildWindowsShawlArgv({ component: 'bot', serviceKey: 'bot', launch: botLaunch });
  const botEnvironment = [
    ['HOME', botLaunch.homeDirectory], ['USERPROFILE', botLaunch.homeDirectory],
    ['NODE_OPTIONS', ''], ['NODE_PATH', ''], ['CHANNELS_CONFIG', botLaunch.channelsConfig],
    ['GJC_REMOTE_SERVICE_COMPONENT', 'bot'], ['GJC_REMOTE_SERVICE_KEY', 'bot'],
    ['GJC_REMOTE_SUPERVISOR_SHA256', botLaunch.supervisorSha256],
    ['GJC_REMOTE_RUNTIME_VERSION', botLaunch.runtimeVersion],
    ['GJC_REMOTE_RUNTIME_SOURCE_REVISION', botLaunch.runtimeSourceRevision],
    ['GJC_REMOTE_RUNTIME_SHA256', botLaunch.runtimeSha256],
    ['GJC_REMOTE_ENTRYPOINT_SHA256', botLaunch.entrypointSha256],
    ['GJC_REMOTE_BOOTSTRAP_PATH', botLaunch.bootstrapPath],
    ['GJC_REMOTE_BOOTSTRAP_SHA256', botLaunch.bootstrapSha256],
    ['GJC_REMOTE_BOOTSTRAP_CLOSURE_FINGERPRINT', botLaunch.bootstrapClosureFingerprint],
    ['GJC_REMOTE_RUNTIME_CONFIG_ROOT_IDENTITY_FINGERPRINT', ''],
    ['GJC_REMOTE_RUNTIME_CONFIG_PATH', ''], ['GJC_REMOTE_RUNTIME_CONFIG_SHA256', ''],
    ['GJC_REMOTE_RUNTIME_CONFIG_IDENTITY_FINGERPRINT', ''], ['GJC_REMOTE_SDK_PROFILE_PATH', ''],
    ['GJC_REMOTE_SCOPE_FINGERPRINT', botLaunch.scopeFingerprint],
    ['GJC_REMOTE_EFFECTIVE_CONFIG_FINGERPRINT', botLaunch.effectiveConfigFingerprint],
    ['GJC_REMOTE_CONFIG_SOURCE_IDENTITY_FINGERPRINT', botLaunch.configSourceIdentityFingerprint],
    ['GJC_REMOTE_LAUNCH_FINGERPRINT', windowsServiceLaunchFingerprint(botLaunch, 'bot', 'bot')],
    ['GJC_REMOTE_RUNTIME_POLICY_FINGERPRINT', botLaunch.runtimePolicyFingerprint],
  ];
  assert.deepEqual(bot, [
    shawl.path, 'run', '--name', 'GJCRemoteBot', '--cwd', botLaunch.workingDirectory,
    ...botEnvironment.flatMap(([key, value]) => ['--env', `${key}=${value}`]),
    '--kill-process-tree', '--restart-if-not', '0', '--restart-delay', '10000',
    '--stop-timeout', '30000', '--log-dir', botLaunch.logDirectory,
    '--log-as', botLaunch.logAs, '--log-cmd-as', botLaunch.logCmdAs,
    '--log-rotate', 'bytes=1048576', '--log-retain', '2', '--',
    botLaunch.runtimePath, botLaunch.entrypointPath,
  ]);
  const daemonLaunch = launchFor('daemon', daemonKey, daemonConfiguration,
    'C:\\ProgramData\\GJC\\releases\\current\\daemon.js');
  const daemon = buildWindowsShawlArgv({ component: 'daemon', serviceKey: daemonKey, launch: daemonLaunch });
  assert.deepEqual(daemon.slice(0, 6), [shawl.path, 'run', '--name', `GJCRemoteDaemon-${daemonKey}`, '--cwd', daemonLaunch.workingDirectory]);
  assert.deepEqual(daemon.slice(daemon.indexOf('--') + 1), [daemonConfiguration.runtimePath, `--config=${daemonLaunch.runtimeConfigPath}`, '--no-env-file', daemonLaunch.entrypointPath]);
  assert.ok(daemon.includes(`GJC_CODING_AGENT_DIR=${daemonLaunch.sdkProfilePath}`));
  assert.ok(daemon.includes(`BUN_INSPECT_PRELOAD=${daemonLaunch.bootstrapPath}`));
  assert.ok(daemon.includes(`XDG_CONFIG_HOME=${daemonLaunch.runtimeConfigRoot}`));
  assert.equal(daemon.filter((argument) => argument === '--env').length, 4 + 6 + 20);
});

const bun = process.env.BUN_BIN || 'bun';
// CI installs Bun, so there the test must not be left out silently.
const withoutBun = process.env.GITHUB_ACTIONS !== 'true' && spawnSync(bun, ['--version']).status !== 0 ? 'requires Bun' : false;
test('Bun runs the daemon with the arguments of the service, and not its configuration file', { skip: withoutBun }, (context) => {
  // A path of a service can contain spaces. The temporary directory can have a short name.
  const work = realpathSync.native(mkdtempSync(join(tmpdir(), 'gjc daemon arguments ')));
  context.after(() => rmSync(work, { recursive: true, force: true }));
  const config = join(work, 'runtime-config', '.bunfig.toml');
  const entry = join(work, 'daemon.js');
  const preload = join(work, 'service-bootstrap.js');
  mkdirSync(join(work, 'runtime-config'));
  writeFileSync(config, '');
  const show = (name) => `console.log(JSON.stringify(['${name}', process.argv.slice(1), process.execArgv]));\n`;
  writeFileSync(entry, show('daemon'));
  writeFileSync(preload, show('guard'));
  const launch = launchFor('daemon', daemonKey);
  const argv = buildWindowsShawlArgv({ component: 'daemon', serviceKey: daemonKey, launch });
  const args = argv.slice(argv.indexOf('--') + 2)
    .map((argument) => argument.replace(launch.runtimeConfigPath, () => config).replace(launch.entrypointPath, () => entry));
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^(?:BUN_|NODE_)/i.test(key)));
  const { status, stdout, stderr } = spawnSync(bun, args, {
    cwd: work, encoding: 'utf8', timeout: 60_000,
    env: { ...env, BUN_INSPECT_PRELOAD: preload, XDG_CONFIG_HOME: join(work, 'runtime-config') },
  });
  assert.equal(status, 0, stderr);
  // The guard accepts exactly these values, see validateRuntime in service-bootstrap-policy.js.
  const seen = [[entry], [`--config=${config}`, '--no-env-file']];
  assert.deepEqual(stdout.trim().split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line)), [['guard', ...seen], ['daemon', ...seen]]);
});

test('resource identity excludes runtime fingerprints and nested SCM runtime facts', () => {
  const descriptor = { name: 'GJCRemoteBot', component: 'bot', runtimeFingerprint: hex('1'), runtime: { state: 'running', processId: 42, fingerprint: hex('2') } };
  const changed = { ...descriptor, runtimeFingerprint: hex('3'), runtime: { state: 'stopped', processId: 0, fingerprint: hex('4') } };
  assert.equal(windowsServiceResourceFingerprint(descriptor), windowsServiceResourceFingerprint(changed));
});

test('disabled first-create is protected, marked, demand-startable, and has empty failure actions', () => {
  const f = fixture();
  const result = f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });

  assert.equal(result.platformPhase, 'trial');
  assert.equal(f.native.service.startType, 'demand');
  assert.equal(f.native.service.failurePolicy, 'none');
  assert.match(f.native.service.description, /^gjc-remote:v1:[0-9a-f]{64}$/);
  assert.deepEqual(f.native.service.failureActions, []);
  assert.deepEqual(f.native.service.dependencies, []);
  assert.ok(f.serviceController.writes >= 5);
  const mutations = f.native.calls.filter(([name]) => ['create_win32_service_disabled', 'protect_win32_service', 'set_win32_service_start_type', 'set_win32_service_failure_actions', 'set_win32_service_failure_actions_flag'].includes(name)).map(([name]) => name);
  assert.deepEqual(mutations, ['create_win32_service_disabled', 'protect_win32_service', 'set_win32_service_start_type', 'set_win32_service_failure_actions', 'set_win32_service_failure_actions_flag']);
});

test('same-name foreign or unmarked resources are never adopted', () => {
  const existing = { name: 'GJCRemoteBot', serviceRole: roles.management.value, startType: 'auto', failureActions: [], failurePolicy: 'none', dependencies: [], binaryPath: 'C:/foreign.exe', description: 'foreign service', configFingerprint: hex('1'), runtimeFingerprint: hex('2'), runtime: { state: 'stopped', processId: 0, startTime: '', fingerprint: hex('3') } };
  const f = fixture({ existing });
  assert.throws(() => f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null }), (e) => e.code === 'SERVICE_ACCESS_DENIED');
  const foreign = { ...existing, serviceRole: 'bot' }; const g = fixture({ existing: foreign });
  assert.throws(() => g.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null }), (e) => e.code === 'SERVICE_MANUAL_CLEANUP' && e.reason === 'foreign-resource' && e.writes === 0);
  const unmarked = { ...existing, serviceRole: 'bot', description: '' }; const j = fixture({ existing: unmarked });
  assert.throws(() => j.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null }), (e) => e.code === 'SERVICE_MANUAL_CLEANUP' && e.reason === 'unmarked-resource');
  const ownedByOther = { ...existing, description: `gjc-remote:v1:${hex('4')}` };
  const h = fixture({ existing: ownedByOther });
  assert.throws(() => h.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null }), (e) => e.code === 'SERVICE_ACCESS_DENIED');
});

test('trial start requires a fresh wrapper PID, start time, and running state', async () => {
  const f = fixture(); f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  const beforePid = f.native.service.runtime.processId;
  const trial = await f.serviceController.startTrial({});
  assert.ok(trial.wrapper.pid > beforePid); assert.equal(trial.process.facts.startTime, `start-${trial.wrapper.pid}`); assert.equal(f.native.service.runtime.state, 'running');
  assert.equal(f.native.calls.filter(([name]) => name === 'start_win32_service').length, 1);
  const g = fixture(); g.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null }); g.native.fault('start_win32_service', { code: 'SERVICE_IO_FAILED', writes: 0 });
  await assert.rejects(g.serviceController.startTrial({}), (e) => e.code === 'SERVICE_IO_FAILED');
});

test('startup gate reduces native observer pages and refuses foreign epochs, epoch changes, and timeouts', async () => {
  const publish = (x) => x.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  const f = fixture(); publish(f); const trial = await f.serviceController.startTrial({});
  const boundary = f.session.state.boundary;
  assert.equal(boundary.phase, 'observed'); assert.equal(boundary.revision, 2); assert.equal(boundary.boundaryFingerprint, trial.boundaryFingerprint);
  assert.equal(boundary.initialCursor.families[1].files.length, 0); assert.equal(boundary.wrapperEpochFingerprint, f.native.process.wrapperEpoch);
  const names = f.native.calls.map(([name]) => name);
  // The boundary cursor is captured before StartService; the budget begins there.
  assert.ok(names.indexOf('open_win32_service_log_observer') < names.indexOf('start_win32_service'));
  f.native.pageBytes = 16;
  const proof = await f.serviceController.runStartupGate({ trial, observeApplication: observeWith() });
  assert.equal(proof.clockKind, 'windows-boot-tick'); assert.equal(proof.boundaryFingerprint, boundary.boundaryFingerprint);
  assert.equal(proof.deadlineTickMs, boundary.deadlineTickMs); assert.equal(proof.bootFingerprint, boundary.bootFingerprint);
  assert.ok(f.native.calls.filter(([name]) => name === 'read_win32_service_log_observer').length > 2);
  assert.ok(f.native.calls.every(([name, ...args]) => name !== 'read_win32_service_log_observer' || args[2] === WINDOWS_SERVICE_CONTROLLER_LIMITS.logReadBytes));

  const g = fixture(); g.native.readyMode = 'foreign'; publish(g); const gt = await g.serviceController.startTrial({});
  await assert.rejects(g.serviceController.runStartupGate({ trial: gt, observeApplication: observeWith() }), (e) => e.code === 'SERVICE_STARTUP_TIMEOUT' && e.reason === 'log-epoch-invalid');
  assert.equal(g.session.state.proof, null); assert.equal(g.native.calls.at(-1)[0], 'close_service_handle');

  const h = fixture(); publish(h); const ht = await h.serviceController.startTrial({}); h.native.process.childEpoch = hex('0');
  await assert.rejects(h.serviceController.runStartupGate({ trial: ht, observeApplication: observeWith() }), (e) => e.code === 'SERVICE_STARTUP_TIMEOUT' && e.reason === 'process-epoch-changed');

  const t = fixture(); t.native.readyMode = 'none'; publish(t); const tt = await t.serviceController.startTrial({});
  await assert.rejects(t.serviceController.runStartupGate({ trial: tt, observeApplication: observeWith() }), (e) => e.code === 'SERVICE_STARTUP_TIMEOUT' && e.reason === 'startup-receipt-invalidated');
  assert.ok(t.native.tick >= t.session.state.boundary.deadlineTickMs);

  const n = fixture(); publish(n); const nt = await n.serviceController.startTrial({});
  await assert.rejects(n.serviceController.runStartupGate({ trial: nt, observeApplication: () => null }), (e) => e.code === 'SERVICE_INVALID');
});

test('Windows service controller startup output binds the service proof, never either platform configuration hash', async () => {
  for (const component of ['bot', 'daemon']) {
    const f = fixture({ component });
    const metadata = serviceMetadataFor(f.transaction);
    const trialPlatform = f.transaction.transition.platformResourceFingerprint;
    const finalPlatform = f.transaction.transition.expectedAfterResourceFingerprint;
    assert.equal(metadata.resource.platformResourceFingerprint, finalPlatform);
    assert.equal(f.transaction.final.manifestFingerprint, metadata.manifest.manifestFingerprint);
    assert.equal(f.transaction.final.resourceProof, metadata.resource.resourceProof);
    assert.equal(new Set([trialPlatform, finalPlatform, metadata.resource.resourceProof]).size, 3);
    const entrypointPath = launchFor(component, f.session.serviceKey).entrypointPath;
    f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(hex('d'), entrypointPath), expectedCurrentSha256: null });
    const trial = await f.serviceController.startTrial({});
    const proof = await f.serviceController.runStartupGate({ trial, observeApplication: observeWith(component) });
    assert.equal(proof.resourceProof, metadata.resource.resourceProof);
    assert.notEqual(proof.resourceProof, trialPlatform);
    assert.notEqual(proof.resourceProof, finalPlatform);
    assert.equal(f.session.state.proof.startupProof, proof.startupProof);

    // Guard-double checks, not real protected-store admission.
    const prior = f.session.readStartupProof();
    const proofFields = { ...proof };
    for (const generated of ['schemaVersion', 'kind', 'startupProof']) delete proofFields[generated];
    for (const fields of [
      { resourceProof: trialPlatform }, { resourceProof: finalPlatform },
      { transactionId: 'tx-foreign' }, { serviceGeneration: proof.serviceGeneration + 1 },
      { applicationManifestFingerprint: hex('0') }, { boundaryFingerprint: hex('0') },
      { bootFingerprint: hex('0') },
    ]) {
      const forged = buildServiceStartupProof({ ...proofFields, ...fields });
      assert.throws(() => f.session.publishStartupProof(forged, prior), (error) => error.code === 'SERVICE_SCOPE_MISMATCH');
      assert.equal(f.session.state.proof.startupProof, proof.startupProof);
    }
    assert.throws(() => f.session.publishStartupProof(proof, { present: false, value: null }), (error) => error.code === 'SERVICE_STALE');
  }
});

test('fault injection preserves closed error codes and cumulative native writes', () => {
  const f = fixture(); f.native.fault('create_win32_service_disabled', { code: 'SERVICE_IO_FAILED', writes: 3, ambiguous: true });
  assert.throws(() => f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null }), (e) => e.code === 'SERVICE_IO_FAILED' && e.writes === 3 && e.ambiguous === true);
  const before = f.serviceController.writes; assert.equal(before, 3);
  assert.throws(() => f.serviceController.publishSuppressedResource({ phase: 'bad', release: release(), expectedCurrentSha256: null }), (e) => e.code === 'SERVICE_INVALID' && e.writes === before);
});

test('raw native create handle contributes exactly one effect before publication setters', () => {
  const f = fixture();
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  // Create 1, protect 3 (ACL, preshutdown timeout, marker), three setters.
  assert.equal(f.native.writes, 7);
  assert.equal(f.serviceController.writes, f.native.writes);
  assert.equal(f.native.calls.filter(([method]) => method === 'create_win32_service_disabled').length, 1);
});

test('raw native create effect survives failure of the first post-create query', () => {
  const f = fixture();
  f.native.fault('query_win32_service', { code: 'SERVICE_IO_FAILED', writes: 0, ambiguous: false });
  assert.throws(() => f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null }),
    (error) => error.code === 'SERVICE_IO_FAILED' && error.writes === 1 && error.ambiguous === false);
  assert.equal(f.serviceController.writes, 1);
  assert.equal(f.native.writes, 1);
  assert.equal(f.native.calls.some(([method]) => method === 'protect_win32_service'), false);
  assert.equal(f.native.calls.at(-1)[0], 'close_win32_service');
});

test('raw native create effect accumulates reported and unknown setter failures without replay', () => {
  for (const reported of [0, 3, undefined]) {
    const f = fixture();
    const failure = { code: 'SERVICE_IO_FAILED', ambiguous: false };
    if (reported !== undefined) failure.writes = reported;
    f.native.fault('protect_win32_service', failure);
    assert.throws(() => f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null }),
      (error) => error.code === 'SERVICE_IO_FAILED' && error.writes === 1 + (reported ?? 0) && error.ambiguous === (reported === undefined));
    assert.equal(f.serviceController.writes, 1 + (reported ?? 0));
    assert.equal(f.native.calls.filter(([method]) => method === 'create_win32_service_disabled').length, 1);
    assert.equal(f.native.calls.at(-1)[0], 'close_win32_service');
  }
});

test('C4 callable recovery carries the durable journal phase rather than the platform phase', async () => {
  const f = fixture();
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  await f.serviceController.startTrial({});
  const recovery = freshServiceController(f).recoverTrialState();
  assert.equal(recovery.recovery, 'resume');
  assert.ok(recovery.trial, 'resume must carry an actually reconstructed callable trial');
  assert.equal(recovery.platformPhase, 'trial');
  const head = f.session.state.entries.at(-1);
  assert.equal(head.phase, 'trial-start-observed');
  assert.equal(recovery.phase, head.phase);
});

test('C4 action recovery reports its classified input phase after promoting the journal head', async () => {
  const f = fixture();
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  await f.serviceController.startTrial({});
  const previous = f.session.state.entries.at(-1);
  const action = buildServiceTransaction({ ...previous, phase: 'trial-start-intent', substep: 'action', previousJournalFingerprint: previous.transactionFingerprint });
  f.session.state.entries.push(action);
  const recovery = freshServiceController(f).recoverTrialState();
  assert.equal(recovery.recovery, 'resume');
  assert.ok(recovery.trial);
  assert.equal(f.session.state.entries.at(-1).phase, 'trial-start-observed');
  assert.equal(recovery.phase, action.phase);
  assert.notEqual(recovery.phase, f.session.state.entries.at(-1).phase);
});

test('C4 manual-cleanup recovery carries the durable journal phase without authorizing replay', () => {
  const f = fixture();
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  f.native.service.startType = 'disabled';
  const fresh = freshServiceController(f);
  const before = fresh.writes;
  const recovery = fresh.recoverTrialState();
  assert.equal(recovery.recovery, 'manual-cleanup');
  assert.equal(recovery.trial, undefined);
  assert.equal(fresh.writes, before);
  assert.equal(recovery.phase, f.session.state.entries.at(-1).phase);
});

test('C4 final-looking recovery remains pending with its durable phase and never claims resume', async () => {
  const f = fixture();
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  const trial = await f.serviceController.startTrial({});
  await f.serviceController.runStartupGate({ trial, observeApplication: observeWith() });
  f.serviceController.armFinalRestart();
  f.serviceController.enableFinal();
  const fresh = freshServiceController(f);
  const before = fresh.writes;
  const recovery = fresh.recoverTrialState();
  assert.equal(recovery.platformPhase, 'final');
  assert.equal(recovery.recovery, 'pending');
  assert.equal(recovery.reason, 'log-cursor-invalid');
  assert.equal(recovery.trial, undefined);
  assert.equal(fresh.writes, before);
  assert.equal(recovery.phase, f.session.state.entries.at(-1).phase);
});

test('C1 final resource binding prefers its observed identity over the same release projected trial', async () => {
  const f = fixture();
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  const trial = await f.serviceController.startTrial({});
  await f.serviceController.runStartupGate({ trial, observeApplication: observeWith() });
  f.serviceController.armFinalRestart();
  f.serviceController.enableFinal();
  const observed = freshServiceController(f).probe();
  assert.equal(observed.platformPhase, 'final');
  assert.equal(observed.resourceFingerprint, f.transaction.transition.expectedAfterResourceFingerprint);
  assert.equal(observed.releaseBinding.applicationManifestFingerprint, hex('d'));
});

test('C1 final resource binding refuses when observed and projected identities are both undeclared', async () => {
  const f = fixture();
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  const trial = await f.serviceController.startTrial({});
  await f.serviceController.runStartupGate({ trial, observeApplication: observeWith() });
  f.serviceController.armFinalRestart();
  f.serviceController.enableFinal();
  f.native.configDrift = hex('0');
  const fresh = freshServiceController(f);
  const before = f.native.calls.length;
  assert.throws(() => fresh.probe(),
    (error) => error.code === 'SERVICE_MANUAL_CLEANUP' && error.reason === 'resource-drift');
  assert.equal(fresh.writes, 0);
  assert.deepEqual(f.native.calls.slice(before).filter(([name]) => !['open_win32_service', 'query_win32_service', 'close_win32_service'].includes(name)), []);
});

test('controller loss, reboot, and changed process epochs classify as retrial', async () => {
  const f = fixture(); f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null }); const trial = await f.serviceController.startTrial({});
  f.native.process = null; assert.equal(f.serviceController.recoverTrialState().recovery, 'retrial'); assert.equal(f.serviceController.recoverTrialState().reason, 'controller-loss');
  const g = fixture(); g.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null }); const gt = await g.serviceController.startTrial({});
  await g.serviceController.runStartupGate({ trial: gt, observeApplication: observeWith() }); g.native.boot = 'win32:2'; assert.equal(g.serviceController.recoverTrialState().reason, 'reboot');
});

test('final activation rechecks the native observer before AUTO and failure actions', async () => {
  const publish = (x) => x.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  const f = fixture(); publish(f); const trial = await f.serviceController.startTrial({});
  await f.serviceController.runStartupGate({ trial, observeApplication: observeWith() });
  f.native.appendLog('child', 'bot: steady\n');
  f.serviceController.armFinalRestart(); assert.equal(f.native.service.startType, 'auto');
  f.serviceController.enableFinal(); assert.notEqual(f.native.service.failurePolicy, 'none');

  const g = fixture(); publish(g); const gt = await g.serviceController.startTrial({});
  await g.serviceController.runStartupGate({ trial: gt, observeApplication: observeWith() });
  assert.throws(() => freshServiceController(g).armFinalRestart(), (e) => e.code === 'SERVICE_PENDING' && e.reason === 'log-cursor-invalid');
  assert.equal(g.native.service.startType, 'demand');

  const h = fixture(); publish(h); const ht = await h.serviceController.startTrial({});
  await h.serviceController.runStartupGate({ trial: ht, observeApplication: observeWith() });
  h.native.process.childEpoch = hex('0');
  assert.throws(() => h.serviceController.armFinalRestart(), (e) => e.code === 'SERVICE_STARTUP_TIMEOUT' && e.reason === 'startup-receipt-invalidated');
  assert.equal(h.native.service.startType, 'demand'); assert.equal(h.native.service.failurePolicy, 'none');
  assert.throws(() => h.serviceController.armFinalRestart(), (e) => e.code === 'SERVICE_PENDING' && e.reason === 'log-cursor-invalid');
});

test('activation accepts exactly the planned state between its two steps', async () => {
  const armed = async () => {
    const f = fixture();
    f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
    const trial = await f.serviceController.startTrial({});
    await f.serviceController.runStartupGate({ trial, observeApplication: observeWith() });
    f.serviceController.armFinalRestart();
    return f;
  };
  const f = await armed();
  const between = freshServiceController(f).probe();
  assert.equal(between.platformPhase, 'final-auto');
  // Neither declared resource describes this state, so the plan must.
  assert.notEqual(between.resourceFingerprint, f.transaction.transition.platformResourceFingerprint);
  assert.notEqual(between.resourceFingerprint, f.transaction.transition.expectedAfterResourceFingerprint);
  const refused = (error) => error.code === 'SERVICE_MANUAL_CLEANUP' && error.reason === 'resource-drift';
  for (const change of [{ displayName: 'changed' }, { delayedAutoStart: true }, { accountName: 'other' }]) {
    const g = await armed();
    Object.assign(g.native.service, change);
    assert.throws(() => freshServiceController(g).probe(), refused, JSON.stringify(change));
  }
  // A controller bound to another launch cannot vouch for this one, nor for a
  // service that was changed to that other launch: the transaction declares neither.
  const newer = 'C:\\ProgramData\\GJC\\releases\\newer\\bot.js';
  assert.throws(() => freshServiceController(f, { entrypointPath: newer }).probe(), refused);
  f.native.service.binaryPath = serializeWindowsCommandLine(buildWindowsShawlArgv({ component: 'bot', serviceKey: 'bot',
    launch: launchFor('bot', 'bot', botConfiguration, newer) }));
  assert.throws(() => freshServiceController(f, { entrypointPath: newer }).probe(), refused);
});

test('a wrapper that ignores the stop is terminated, and quiescence still needs the end of its child', async () => {
  const ended = await trialWithChild({});
  ended.native.retainTree = true;
  const result = await ended.stop();
  assert.deepEqual([result.quiescent, result.tree, result.forced, result.terminated], [true, 'empty', true, 2]);
  assert.equal(ended.session.state.entries.at(-1).phase, 'quiescent');

  const survived = await trialWithChild({ lingers: Infinity });
  survived.native.retainTree = true;
  await assert.rejects(survived.stop(), (error) => error.code === 'SERVICE_TREE_SURVIVOR' && error.ambiguous === true);
  assert.equal(survived.session.state.entries.some((entry) => entry.phase === 'quiescent'), false);
  for (const { native } of [ended, survived]) {
    assert.equal(native.calls.filter(([name]) => name === 'terminate_win32_service_tree').length, 1);
  }
});

test('job flag alone cannot replace native process-tree proof; force termination requires exact evidence', async () => {
  const f = fixture(); f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null }); await f.serviceController.startTrial({});
  // Simulate a Shawl Job flag that failed to quiesce the native tree. The SCM
  // stop call succeeds but leaves residual evidence for explicit enumeration.
  const expected = f.serviceController.probe().resourceFingerprint;
  f.native.retainTree = true;
  f.native.badTree = true;
  await assert.rejects(f.serviceController.stopAndQuiesce({ deadlineMs: 1, expectedResourceFingerprint: expected }), (e) => e.code === 'SERVICE_TREE_SURVIVOR' || e.reason === 'tree-overflow' || e.reason === 'tree-survivor');
});

test('the check of a launch waits for a rotated log and ends at its limit', async () => {
  const f = fixture();
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  const { writes } = f.serviceController;
  const opens = () => f.native.calls.filter(([name]) => name === 'open_win32_service_log_observer').length;
  const open = f.native.open_win32_service_log_observer;
  let failures = ['SERVICE_OUTPUT_LIMIT', 'SERVICE_PENDING'];
  f.native.open_win32_service_log_observer = (...args) => {
    if (failures.length > 0) f.native.fault('open_win32_service_log_observer', { code: failures.shift(), writes: 0 });
    return open.apply(f.native, args);
  };
  const controller = () => createWindowsServiceController({ native: Object.freeze({ ...f.native.facade,
    open_win32_service_log_observer: (...args) => f.native.open_win32_service_log_observer(...args) }),
    session: f.session, roles, configuration: botConfiguration, launch: launchFor(), shawl, clock: () => 1_000_000, sleep: async () => {} });
  await controller().checkLaunch();
  assert.equal(opens(), 3);
  failures = Array(100).fill('SERVICE_OUTPUT_LIMIT');
  await assert.rejects(controller().checkLaunch(), { code: 'SERVICE_OUTPUT_LIMIT', writes: 0 });
  assert.equal(opens(), 3 + WINDOWS_SERVICE_CONTROLLER_LIMITS.launchCheckAttempts);
  failures = ['SERVICE_ACCESS_DENIED'];
  await assert.rejects(controller().checkLaunch(), { code: 'SERVICE_ACCESS_DENIED', writes: 0 });
  assert.equal(opens(), 4 + WINDOWS_SERVICE_CONTROLLER_LIMITS.launchCheckAttempts);
  assert.equal(f.serviceController.writes, writes);
});

test('a registration that Windows could not return again is refused by the plan', () => {
  const plan = (length) => {
    const base = `C:\\${'d'.repeat(length)}`;
    const configuration = { ...daemonConfiguration, workingDirectory: `${base}\\daemon`, homeDirectory: `${base}\\home`, logDirectory: `${base}\\log` };
    const f = fixture({ component: 'daemon', configuration });
    return createWindowsServiceController({ native: f.native.facade, session: f.session, roles, configuration,
      launch: launchFor('daemon', daemonKey, configuration), shawl, clock: () => 1_000_000, sleep: async () => {} })
      .planResource({ phase: 'trial', applicationManifestFingerprint: hex('d') });
  };
  const { resourceDescriptor } = plan(10);
  assert.ok(resourceDescriptor.binaryPath.length > 3000);
  assert.throws(() => plan(150), { code: 'SERVICE_INVALID', reason: 'registration-too-long', writes: 0, ambiguous: false });
});

test('stop, predecessor-safe removal, and exact closed errors preserve cumulative writes', async () => {
  const f = fixture(); f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null }); await f.serviceController.startTrial({});
  const stopped = await f.serviceController.stopAndQuiesce({ deadlineMs: 1, expectedResourceFingerprint: f.serviceController.probe().resourceFingerprint }); assert.equal(stopped.quiescent, true); const fingerprint = f.serviceController.probe().resourceFingerprint;
  assert.throws(() => f.serviceController.removeResource({ expectedResourceFingerprint: hex('0') }), (e) => e.code === 'SERVICE_MANUAL_CLEANUP' && e.reason === 'resource-drift');
  assert.deepEqual(f.serviceController.removeResource({ expectedResourceFingerprint: fingerprint }), { serviceName: 'GJCRemoteBot', removed: true }); assert.equal(f.serviceController.probe().platformPhase, 'absent');
  // An absent name without a tombstone receipt is deletion-pending, not proof
  // that this transaction's resource was removed.
  const g = fixture(); const before = g.serviceController.writes;
  assert.throws(() => g.serviceController.removeResource({ expectedResourceFingerprint: hex('a') }), (e) => e.code === 'SERVICE_PENDING');
  assert.equal(g.serviceController.writes, before);
  assert.ok(WINDOWS_SERVICE_ERROR_CODES.includes('SERVICE_AMBIGUOUS'));
});

test('deletionPending never reports removal while SCM name remains', async () => {
  const f = fixture(); f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null }); await f.serviceController.startTrial({});
  await f.serviceController.stopAndQuiesce({ deadlineMs: 1, expectedResourceFingerprint: f.serviceController.probe().resourceFingerprint });
  const fingerprint = f.serviceController.probe().resourceFingerprint;
  f.native.retainAfterDelete = true;
  assert.throws(() => f.serviceController.removeResource({ expectedResourceFingerprint: fingerprint }), (e) => e.code === 'SERVICE_PENDING' && e.reason === 'deletion-pending');
  assert.notEqual(f.serviceController.probe().platformPhase, 'absent');
});

test('PID-zero stop refuses without a service-scoped post-stop tree receipt', async () => {
  const f = fixture(); f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  const before = f.native.calls.length;
  await assert.rejects(f.serviceController.stopAndQuiesce({ deadlineMs: 1, expectedResourceFingerprint: f.serviceController.probe().resourceFingerprint }), (e) => e.code === 'SERVICE_PENDING' && e.reason === 'ambiguous-process-tree');
  assert.equal(f.native.calls.slice(before).some(([name]) => name === 'stop_win32_service' || name === 'terminate_win32_service_tree'), false);
});

test('detached process tree with absent SCM name never reports quiescent', async () => {
  const f = fixture();
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  await f.serviceController.startTrial({});
  f.session.state.entries = [detachedUninstallTransaction(f.transaction.transition.platformResourceFingerprint)];
  // The wrapper remains alive while its SCM registration disappears. There is
  // no service-scoped receipt that could prove this detached tree stopped.
  f.native.service = null;
  await assert.rejects(
    f.serviceController.stopAndQuiesce({ deadlineMs: 1 }),
    (error) => (error.code === 'SERVICE_PENDING' || error.code === 'SERVICE_MANUAL_CLEANUP') && error.reason === 'ambiguous-process-tree',
  );
});

test('Windows command serializer matches native quote/backslash rules', () => {
  assert.equal(serializeWindowsCommandLine(['C:/Program Files/GJC\\', 'plain', 'a\\"b']), '"C:/Program Files/GJC\\\\" "plain" "a\\\\\\"b"');
});

test('password-required accounts refuse null and pass bounded non-persisted password', () => {
  assert.throws(() => fixture({ servicePasswordRequired: true }), (error) => error.code === 'SERVICE_INVALID' && error.reason === 'service-password-required');
  const f = fixture({ servicePasswordRequired: true, servicePassword: 'secret' });
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  const create = f.native.calls.find(([name]) => name === 'create_win32_service_disabled');
  assert.equal(create[4], 'secret');
  assert.deepEqual(create[5], roles);
  assert.throws(() => fixture({ servicePassword: '\0' }), (error) => error.code === 'SERVICE_INVALID');
});

test('publish CAS rejects a current-resource expectation on absent or stale transactions', () => {
  const f = fixture();
  assert.throws(() => f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: hex('1') }), (error) => error.code === 'SERVICE_MANUAL_CLEANUP' && error.reason === 'recreated-resource');
  const stale = fixture({ transaction: transactionFixture({ applicationManifestFingerprint: hex('e') }) });
  assert.throws(() => stale.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null }), (error) => error.code === 'SERVICE_STALE');
});

test('pending journal is refused before any SCM mutation', () => {
  const f = fixture();
  f.session.state.pending = { phase: 'transition-marker-intent', substep: 'action' };
  assert.throws(() => f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null }), (error) => error.code === 'SERVICE_PENDING');
  assert.equal(f.native.calls.filter(([name]) => name.endsWith('_win32_service')).length, 0);
});

test('store-shaped pending tail completes its exact entry before native action', () => {
  const f = fixture();
  const committed = f.session.state.entries.at(-1);
  const pending = buildServiceTransaction({ ...committed, phase: 'transition-marker-intent', substep: 'action', previousJournalFingerprint: committed.transactionFingerprint });
  let head = committed;
  let pendingTail = pending;
  f.session.state.entries.push(pending);
  f.session.readJournal = () => ({ head: { present: true, value: head }, entries: [...f.session.state.entries], pending: pendingTail });
  f.session.appendJournal = (entry) => {
    assert.deepEqual(entry, pendingTail ?? entry);
    if (pendingTail !== null) { pendingTail = null; head = entry; return; }
    f.session.state.entries.push(entry); head = entry;
  };
  const beforeNative = f.native.calls.length;
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  assert.ok(f.native.calls.slice(beforeNative).some(([name]) => name === 'create_win32_service_disabled'));
  assert.equal(pendingTail, null);
});

test('unmarked same-name create replay refuses without adoption or native mutation', () => {
  const existing = { name: 'GJCRemoteBot', serviceRole: 'bot', description: '', startType: 'disabled', binaryPath: 'C:/foreign.exe', configFingerprint: hex('1'), failurePolicy: 'none', failureActions: [], runtime: { state: 'stopped', processId: 0, startTime: '', fingerprint: hex('3') } };
  const f = fixture({ existing });
  const committed = f.session.state.entries.at(-1);
  f.session.state.entries[0] = buildServiceTransaction({ ...committed, phase: 'transition-marker-intent', substep: 'action', previousJournalFingerprint: committed.transactionFingerprint });
  const before = f.native.calls.length;
  assert.throws(() => f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null }), (error) => error.code === 'SERVICE_MANUAL_CLEANUP' && error.reason === 'unmarked-resource' && error.writes === 0);
  assert.deepEqual(f.native.calls.slice(before).filter(([name]) => name.includes('_win32_service') && !name.startsWith('open_') && !name.startsWith('query_') && !name.startsWith('close_') && !name.startsWith('plan_')), []);
});

test('trial-start action replay calls StartService when the wrapper epoch is absent', async () => {
  const f = fixture();
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  const committed = f.session.state.entries.at(-1);
  f.session.state.entries.push(buildServiceTransaction({ ...committed, phase: 'trial-start-intent', substep: 'action', previousJournalFingerprint: committed.transactionFingerprint }));
  await f.serviceController.startTrial({});
  assert.equal(f.native.calls.filter(([name]) => name === 'start_win32_service').length, 1);
});

test('transition action replay reconciles an already-applied protected resource', () => {
  const f = fixture();
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  const committed = f.session.state.entries.at(-1);
  f.session.state.entries.push(buildServiceTransaction({ ...committed, phase: 'transition-marker-intent', substep: 'action', previousJournalFingerprint: committed.transactionFingerprint }));
  const before = f.native.calls.length;
  const result = f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  assert.equal(result.platformPhase, 'trial');
  assert.deepEqual(f.native.calls.slice(before).filter(([name]) => ['protect_win32_service', 'configure_win32_service_launch', 'set_win32_service_marker', 'set_win32_service_start_type', 'set_win32_service_failure_actions', 'set_win32_service_failure_actions_flag'].includes(name)), []);
});

test('transition replay refuses a mutation between probe and mutate handle without setters', () => {
  const f = fixture({ mutateOnMutateOpen: true });
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  const committed = f.session.state.entries.at(-1);
  f.session.state.entries.push(buildServiceTransaction({ ...committed, phase: 'transition-marker-intent', substep: 'observed', previousJournalFingerprint: committed.transactionFingerprint }));
  const before = f.native.calls.length;
  assert.throws(() => f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null }), (error) => error.code === 'SERVICE_MANUAL_CLEANUP' && error.reason === 'resource-drift');
  assert.deepEqual(f.native.calls.slice(before).filter(([name]) => ['protect_win32_service', 'configure_win32_service_launch', 'set_win32_service_marker', 'set_win32_service_start_type', 'set_win32_service_failure_actions', 'set_win32_service_failure_actions_flag'].includes(name)), []);
});

test('runtime changes do not false-drift static CAS across start and stop', async () => {
  const f = fixture();
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  const identity = f.serviceController.probe().resourceFingerprint;
  f.native.service.runtime = { ...f.native.service.runtime, state: 'stopped', processId: 0, fingerprint: hex('1'), checkpoint: 7, waitHint: 250 };
  assert.equal(f.serviceController.probe().resourceFingerprint, identity);
  const trial = await f.serviceController.startTrial({ expectedResourceFingerprint: identity });
  f.native.service.runtime = { ...f.native.service.runtime, fingerprint: hex('2'), controlsAccepted: 1, checkpoint: 9 };
  assert.equal(f.serviceController.probe().resourceFingerprint, identity);
  const stopped = await f.serviceController.stopAndQuiesce({ deadlineMs: 1000, expectedResourceFingerprint: identity });
  assert.equal(stopped.quiescent, true);
  assert.equal(f.serviceController.probe().resourceFingerprint, identity);
  assert.equal(trial.resourceFingerprint, identity);
});

test('runtime changes do not false-drift trial action replay', async () => {
  const f = fixture();
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  const identity = f.serviceController.probe().resourceFingerprint;
  f.native.service.runtime = { ...f.native.service.runtime, fingerprint: hex('5'), checkpoint: 11 };
  const committed = f.session.state.entries.at(-1);
  f.session.state.entries.push(buildServiceTransaction({ ...committed, phase: 'trial-start-intent', substep: 'action', previousJournalFingerprint: committed.transactionFingerprint }));
  const trial = await f.serviceController.startTrial({ expectedResourceFingerprint: identity });
  assert.equal(trial.resourceFingerprint, identity);
  assert.equal(f.serviceController.probe().resourceFingerprint, identity);
});

test('a wrapper that has just ended is ambiguous and not a changed resource', async () => {
  const f = fixture({ stopPending: true, stopPendingPolls: 50 });
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  await f.serviceController.startTrial({});
  const controller = () => createWindowsServiceController({ native: Object.freeze({ ...f.native.facade, read_process_facts: () => null }),
    session: f.session, roles, configuration: botConfiguration, launch: launchFor(), shawl, clock: () => 1_000_000, sleep: async () => {} });
  const ambiguous = (error) => error.code === 'SERVICE_PROCESS_AMBIGUOUS' && error.reason === 'ambiguous-process-tree' && error.ambiguous === true;
  assert.throws(() => controller().probe(), ambiguous);
  // The service manager still reports the process ID of the wrapper.
  f.native.stopPendingActive = true;
  await assert.rejects(controller().stopAndQuiesce({ deadlineMs: 1000 }), ambiguous);
  assert.equal(f.native.calls.some(([name]) => name === 'stop_win32_service'), false);
});

test('STOP_PENDING is polled before the first tree-empty receipt', async () => {
  const f = fixture({ stopPending: true, stopPendingPolls: 3 });
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  await f.serviceController.startTrial({});
  const before = f.native.calls.length;
  const result = await f.serviceController.stopAndQuiesce({ deadlineMs: 1000, expectedResourceFingerprint: f.serviceController.probe().resourceFingerprint });
  assert.equal(result.quiescent, true);
  const calls = f.native.calls.slice(before).map(([name]) => name);
  const afterStop = calls.slice(calls.indexOf('stop_win32_service') + 1);
  // The captured processes are read only after the last SCM poll, and the tree of
  // an exited root is never enumerated.
  assert.ok(afterStop.filter((name) => name === 'query_win32_service').length >= 3);
  assert.ok(afterStop.indexOf('read_process_facts') > afterStop.lastIndexOf('query_win32_service'));
  assert.equal(afterStop.includes('enumerate_process_tree'), false);
});

test('a stop that the service reports late is waited for, not repeated and not refused', async () => {
  const f = await trialWithChild({ lingers: 1 });
  f.native.lateStop = 3;
  const result = await f.stop();
  assert.deepEqual([result.quiescent, result.tree, result.forced], [true, 'empty', false]);
  assert.equal(f.native.calls.filter(([name]) => name === 'stop_win32_service').length, 1);
  assert.equal(f.native.calls.some(([name]) => name === 'terminate_win32_service_tree'), false);
  assert.equal(f.session.state.entries.at(-1).phase, 'quiescent');
});

test('a service that never reports the stop is terminated when the stop window ends', async () => {
  const f = await trialWithChild({});
  f.native.lateStop = Infinity;
  const result = await f.stop();
  assert.deepEqual([result.quiescent, result.tree, result.forced, result.terminated], [true, 'empty', true, 2]);
  assert.equal(f.native.calls.filter(([name]) => name === 'terminate_win32_service_tree').length, 1);
});

test('a stop resumed after its acknowledgement reads the tree again and completes', async () => {
  const f = await trialWithChild({});
  for (const substep of ['intent', 'action', 'observed']) {
    const previous = f.session.state.entries.at(-1);
    f.session.state.entries.push(buildServiceTransaction({ ...previous, phase: 'stopping', substep, previousJournalFingerprint: previous.transactionFingerprint }));
  }
  f.native.lateStop = 2;
  const before = f.native.calls.length;
  const result = await freshServiceController(f).stopAndQuiesce({ deadlineMs: 1000 });
  assert.deepEqual([result.quiescent, result.forced], [true, false]);
  const calls = f.native.calls.slice(before).map(([name]) => name);
  assert.ok(calls.indexOf('enumerate_process_tree') < calls.indexOf('stop_win32_service'));
  assert.equal(calls.filter((name) => name === 'stop_win32_service').length, 1);
});

async function trialWithChild(child) {
  const f = fixture();
  f.native.child = child;
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  const trial = await f.serviceController.startTrial({});
  const stop = () => f.serviceController.stopAndQuiesce({ deadlineMs: 1000, expectedResourceFingerprint: f.serviceController.probe().resourceFingerprint });
  return { ...f, trial, stop };
}

test('a child that appears after the wrapper reports running belongs to the captured trial tree', async () => {
  const f = await trialWithChild({ delay: 2 });
  assert.equal(f.trial.process.tree.processCount, 2);
  await f.serviceController.runStartupGate({ trial: f.trial, observeApplication: observeWith() });
  assert.equal(f.session.state.entries.at(-1).phase, 'startup-observed');
});

for (const [name, child] of [
  ['ends with the wrapper', {}], ['ends later', { lingers: 2 }],
  ['cannot be read while it exits', { unreadable: 2 }], ['left its PID to another process', { reused: true }],
]) {
  test(`stop reports quiescence for a child that ${name}`, async () => {
    const { stop, session } = await trialWithChild(child);
    const result = await stop();
    assert.deepEqual([result.quiescent, result.tree, result.forced, result.terminated], [true, 'empty', false, 2]);
    assert.equal(session.state.entries.at(-1).phase, 'quiescent');
  });
}

for (const [name, child, code] of [
  ['survives', { lingers: Infinity }, 'SERVICE_TREE_SURVIVOR'],
  ['stays unreadable', { unreadable: Infinity }, 'SERVICE_PROCESS_AMBIGUOUS'],
]) {
  test(`stop refuses quiescence for a child that ${name}`, async () => {
    const { stop, session } = await trialWithChild(child);
    await assert.rejects(stop(), (error) => error.code === code && error.ambiguous === true);
    assert.equal(session.state.entries.some((entry) => entry.phase === 'quiescent'), false);
  });
}

test('STOP_PENDING writes:0 acknowledgement and action-head replay never issue a second stop', async () => {
  const f = fixture({ stopPending: true, stopPendingPolls: 3, stopAckWrites: 0 });
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  await f.serviceController.startTrial({});
  const result = await f.serviceController.stopAndQuiesce({ deadlineMs: 1000, expectedResourceFingerprint: f.serviceController.probe().resourceFingerprint });
  assert.equal(result.quiescent, true);
  assert.equal(f.native.calls.filter(([name]) => name === 'stop_win32_service').length, 1);

  const g = fixture({ stopPending: true, stopPendingPolls: 3 });
  g.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  await g.serviceController.startTrial({});
  const committed = g.session.state.entries.at(-1);
  g.session.state.entries.push(buildServiceTransaction({ ...committed, phase: 'stopping', substep: 'intent', previousJournalFingerprint: committed.transactionFingerprint }));
  const stoppingIntent = g.session.state.entries.at(-1);
  g.session.state.entries.push(buildServiceTransaction({ ...stoppingIntent, phase: 'stopping', substep: 'action', previousJournalFingerprint: stoppingIntent.transactionFingerprint }));
  g.native.stopPendingActive = true;
  g.native.service.runtime = { ...g.native.service.runtime, state: 'stop-pending' };
  const beforeCalls = g.native.calls.filter(([name]) => name === 'stop_win32_service').length;
  // Resumed at STOP_PENDING, no tree from before the stop exists, so nothing can
  // prove that the children ended. It must neither stop again nor report success.
  await assert.rejects(g.serviceController.stopAndQuiesce({ deadlineMs: 1000, expectedResourceFingerprint: g.serviceController.probe().resourceFingerprint }),
    (error) => error.code === 'SERVICE_PROCESS_AMBIGUOUS' && error.reason === 'ambiguous-process-tree' && error.ambiguous === true);
  assert.equal(g.native.calls.filter(([name]) => name === 'stop_win32_service').length, beforeCalls);
  assert.equal(g.session.state.entries.filter((entry) => entry.phase === 'stopping').length, 2);
  assert.equal(g.session.state.entries.some((entry) => entry.phase === 'quiescent'), false);
});

test('fresh-controller trial recovery advertises callable continuation for action, observed, and starting heads', async () => {
  for (const head of ['action', 'observed', 'starting']) {
    const f = fixture();
    f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
    await f.serviceController.startTrial({});
    const base = f.session.state.entries.findLast((entry) => entry.phase === 'resource-published');
    const phase = head === 'action' ? 'trial-start-intent' : head === 'observed' ? 'trial-start-observed' : 'starting';
    const substep = head === 'action' ? 'action' : head === 'observed' ? 'observed' : 'intent';
    f.session.state.entries.push(buildServiceTransaction({ ...base, phase, substep, previousJournalFingerprint: base.transactionFingerprint }));
    const fresh = freshServiceController(f);
    const recovery = fresh.recoverTrialState();

    assert.equal(recovery.recovery, 'resume');
    assert.ok(recovery.trial);
    await fresh.runStartupGate({ trial: recovery.trial, observeApplication: observeWith() });
  }
});

test('recovery derives the declared marker/path pair when constructor release is undeclared', async () => {
  const f = fixture();
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  await f.serviceController.startTrial({});
  const fresh = freshServiceController(f, { applicationManifestFingerprint: hex('e'), entrypointPath: 'C:\\ProgramData\\GJC\\releases\\newer\\bot.js' });
  const recovery = fresh.recoverTrialState();
  assert.equal(recovery.recovery, 'resume');
  assert.equal(recovery.trial.releaseBinding.applicationManifestFingerprint, hex('d'));
  assert.equal(recovery.trial.releaseBinding.entrypointPath, release().entrypointPath);
});

test('recovery binds the old entrypoint when old and candidate entrypoints differ', () => {
  const candidatePath = 'C:\\ProgramData\\GJC\\releases\\current\\bot.js';
  const oldPath = 'C:\\ProgramData\\GJC\\releases\\old\\bot.js';
  const f = fixture({ entrypointPath: candidatePath });
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(hex('d')), expectedCurrentSha256: null });
  const asDescriptor = (snapshot) => ({ name: snapshot.name, component: 'bot', serviceKey: 'bot', serviceRole: snapshot.serviceRole, serviceType: snapshot.serviceType, startType: snapshot.startType, errorControl: snapshot.errorControl, tagId: snapshot.tagId, binaryPath: snapshot.binaryPath, loadOrderGroup: snapshot.loadOrderGroup, dependencies: snapshot.dependencies, accountName: snapshot.accountName, displayName: snapshot.displayName, description: snapshot.description, delayedAutoStart: snapshot.delayedAutoStart, failureResetPeriod: snapshot.failureResetPeriod, failureRebootMessage: snapshot.failureRebootMessage, failureCommand: snapshot.failureCommand, failureActionsOnNonCrashFailures: snapshot.failureActionsOnNonCrashFailures, failureActions: snapshot.failureActions, failurePolicy: snapshot.failurePolicy, serviceSidType: snapshot.serviceSidType, requiredPrivileges: snapshot.requiredPrivileges, triggerCount: snapshot.triggerCount, preshutdownTimeout: snapshot.preshutdownTimeout, securitySha256: snapshot.securitySha256, aclMatches: snapshot.aclMatches, accountMatchesRole: snapshot.accountMatchesRole, configFingerprint: snapshot.configFingerprint, runtimeFingerprint: null });
  const candidateLaunch = launchFor('bot', 'bot', botConfiguration, candidatePath);
  const oldLaunch = launchFor('bot', 'bot', botConfiguration, oldPath);
  const candidateSnapshot = { ...f.native.service, binaryPath: serializeWindowsCommandLine(buildWindowsShawlArgv({ component: 'bot', serviceKey: 'bot', launch: candidateLaunch })) };
  const candidateResource = windowsServiceResourceFingerprint(asDescriptor(candidateSnapshot));
  const oldSnapshot = { ...candidateSnapshot, binaryPath: serializeWindowsCommandLine(buildWindowsShawlArgv({ component: 'bot', serviceKey: 'bot', launch: oldLaunch })), description: `gjc-remote:v1:${hex('a')}`, startType: 'demand', failurePolicy: 'none', failureResetPeriod: 0, failureActions: [] };
  oldSnapshot.configFingerprint = win32ConfigFingerprint(oldSnapshot);
  const oldResource = windowsServiceResourceFingerprint(asDescriptor(oldSnapshot));
  const finalResource = f.serviceController.planResource({ phase: 'final', applicationManifestFingerprint: hex('d') }).resourceFingerprint;
  const oldMetadata = serviceMetadataFor({ ...transactionFixture({ applicationManifestFingerprint: hex('a') }), transition: { expectedAfterResourceFingerprint: oldResource } });
  const old = buildServiceOldProof({ disposition: 'stable', manifestFingerprint: oldMetadata.manifest.manifestFingerprint, resourceProof: oldMetadata.resource.resourceProof, applicationManifestFingerprint: hex('a'), shawlManifestFingerprint: shawl.manifestFingerprint, serviceGeneration: 1, activation: 'enabled' }, 'win32');
  const candidate = buildServiceCandidateProof({ disposition: 'release', applicationManifestFingerprint: hex('d'), shawlManifestFingerprint: shawl.manifestFingerprint, releaseSequence: 2, releaseTreeFingerprint: hex('e'), compatibilityFingerprint: hex('f') }, 'win32');
  const transition = buildServiceTransitionProof({ oldFingerprint: old.oldFingerprint, candidateFingerprint: candidate.candidateFingerprint, expectedBeforeResourceFingerprint: oldResource, expectedAfterResourceFingerprint: finalResource, platformResourceFingerprint: candidateResource, platformState: buildServicePlatformState('win32', 'trial') }, 'win32');
  const metadata = serviceMetadataFor({ transactionId: 'tx-update', transactionNonce: '3'.repeat(32), operation: 'update', component: 'bot', serviceKey: 'bot', platform: 'win32', architecture: 'x64', serviceGeneration: 2, old, candidate, transition });
  const final = buildServiceFinalProof({ disposition: 'stable', manifestFingerprint: metadata.manifest.manifestFingerprint, resourceProof: metadata.resource.resourceProof, applicationManifestFingerprint: hex('d'), shawlManifestFingerprint: shawl.manifestFingerprint, serviceGeneration: 2, activation: 'enabled' }, 'win32');
  const fields = { transactionId: 'tx-update', transactionNonce: '3'.repeat(32), operation: 'update', component: 'bot', serviceKey: 'bot', platform: 'win32', architecture: 'x64', serviceGeneration: 2, old, candidate, transition, final };
  const prepared = buildServiceTransaction({ ...fields, phase: 'prepared', substep: 'none', previousJournalFingerprint: hex('0') });
  f.session.state.entries = [buildServiceTransaction({ ...fields, phase: 'transition-marker-intent', substep: 'observed', previousJournalFingerprint: prepared.transactionFingerprint })];
  f.native.service = oldSnapshot;
  f.native.process = { pid: 5001, startTime: 'start-5001', fingerprint: hash('epoch-5001'), treeFingerprint: hash('tree-5001') };
  f.native.service.runtime = { ...f.native.service.runtime, state: 'running', processId: 5001, startTime: 'start-5001', fingerprint: hash('runtime') };
  const recovery = freshServiceController(f, { applicationManifestFingerprint: hex('d'), entrypointPath: candidatePath }).recoverTrialState();
  assert.equal(recovery.recovery, 'resume');
  assert.equal(recovery.releaseBinding.entrypointPath, oldPath);
  assert.equal(recovery.releaseBinding.applicationManifestFingerprint, hex('a'));
});

test('deletion retry validates tombstoned action and accepts delayed absence without DeleteService replay', async () => {
  const f = fixture();
  f.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null });
  await f.serviceController.startTrial({});
  await f.serviceController.stopAndQuiesce({ deadlineMs: 1, expectedResourceFingerprint: f.serviceController.probe().resourceFingerprint });
  const fingerprint = f.serviceController.probe().resourceFingerprint;
  f.native.retainAfterDelete = true;
  assert.throws(() => f.serviceController.removeResource({ expectedResourceFingerprint: fingerprint }), (e) => e.code === 'SERVICE_PENDING' && e.reason === 'deletion-pending');
  const deletes = f.native.calls.filter(([name]) => name === 'delete_win32_service').length;
  f.native.service = null;
  const fresh = freshServiceController(f);
  assert.deepEqual(fresh.removeResource({ expectedResourceFingerprint: fingerprint }), { serviceName: 'GJCRemoteBot', removed: true });
  assert.equal(f.native.calls.filter(([name]) => name === 'delete_win32_service').length, deletes);
  assert.equal(f.session.state.entries.at(-1).phase, 'tombstoned');
  assert.equal(f.session.state.entries.at(-1).substep, 'observed');
});