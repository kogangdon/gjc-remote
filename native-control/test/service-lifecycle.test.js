import assert from 'node:assert/strict';
import test from 'node:test';
import { Writable } from 'node:stream';
import { createServiceLifecycle } from '../src/service-lifecycle.js';
import { observeLinuxServiceAbsence } from '../src/service-linux-status.js';
import { serviceCapabilities } from '../src/capabilities.js';
import { createServiceControllerCallsInternal, getServiceCleanupEvidenceInternal, recordServiceCleanupOutcomeInternal } from '../src/service-store.js';
import { runServiceCli, serviceReceiptBytes } from '../src/service-cli.js';
import { EXIT_CODES, runServiceEntrypoint } from '../src/service-entrypoint-runtime.js';
import {
  buildServiceArtifactBinding,
  buildServiceCandidateProof,
  buildServiceCursorSet,
  buildServiceFinalProof,
  buildServiceManifest,
  buildServiceManualCleanup,
  buildServiceOldProof,
  buildServicePlatformState,
  buildServiceReferenceRecord,
  buildServiceReferenceSlot,
  buildServiceResourceProof,
  buildServiceStartupProof,
  buildServiceTombstone,
  buildServiceTransaction,
  buildServiceTrialBoundary,
  buildServiceTransitionProof,
  serviceArtifactBindingFingerprint,
  serviceConfigurationFingerprint,
  serviceKeyForTarget,
  serviceRolesFingerprint,
  validateServiceArtifactBinding,
  validateServiceReferenceRecord,
  validateServiceTransaction,
  validateServiceTrialBoundarySuccessor,
} from '@gjc-remote/shared/service-lifecycle-envelope';
import { canonicalJson, canonicalJsonBytes, canonicalJsonHash } from '@gjc-remote/shared/strict-json';

const roles = Object.freeze({
  management: { kind: 'uid', value: 'uid:1001' },
  bot: { kind: 'uid', value: 'uid:1002' },
  recovery: { kind: 'uid', value: 'uid:1003' },
  daemon: { kind: 'uid', value: 'uid:1004' },
  system: { kind: 'uid', value: 'uid:0' },
});
const windowsRoles = Object.freeze({
  management: { kind: 'sid', value: 'S-1-5-21-1001' },
  bot: { kind: 'sid', value: 'S-1-5-21-1002' },
  recovery: { kind: 'sid', value: 'S-1-5-21-1003' },
  daemon: { kind: 'sid', value: 'S-1-5-21-1004' },
  system: { kind: 'sid', value: 'S-1-5-18' },
});

function lifecycleStoreError(code, operation, writes = 0, ambiguous = false) {
  const error = new Error(`${operation} failed`);
  Object.assign(error, { name: 'ServiceStoreError', code, operation, writes, ambiguous });
  return error;
}

// Model the authenticated session reader's narrow result, not client input or
// signature verification. The real reader validates the complete signed schema
// and its protected service/reference binding before returning this metadata.
function retainedApplicationMetadata(manifestFingerprint, architecture = 'x64') {
  return Object.freeze({
    purpose: 'application', manifestFingerprint,
    manifest: Object.freeze({
      manifestFingerprint,
      target: Object.freeze({ platform: 'linux', architecture }),
      entrypoints: Object.freeze({ bot: 'bot/src/bot.js', daemon: 'daemon/src/daemon.js' }),
    }),
  });
}

function installedLinuxStatusFixture(architecture = 'x64', component = 'bot') {
  const fixture = readOnlyFixture();
  const target = component === 'bot' ? { component } : { component, hostId: 'fixture-host' };
  const serviceKey = serviceKeyForTarget(target);
  const configuration = {
    runtimePath: '/runtime', workingDirectory: '/work', homeDirectory: '/home', logDirectory: '/log',
    ...(component === 'bot' ? { channelsConfig: '/channels', expectedHostSetFingerprint: '7'.repeat(64), expectedHostCount: 0 } : {}),
  };
  const manifest = buildServiceManifest({
    component, serviceKey, platform: 'linux', architecture, serviceGeneration: 1,
    applicationManifestFingerprint: 'd'.repeat(64), shawlManifestFingerprint: null,
    predecessorManifestFingerprint: null, resourceProof: 'b'.repeat(64),
    configuration, configurationFingerprint: serviceConfigurationFingerprint(configuration, { component, platform: 'linux' }),
    roles, rolesFingerprint: serviceRolesFingerprint(roles, 'linux'),
    platformState: buildServicePlatformState('linux', 'final'),
  });
  const retained = retainedApplicationMetadata(manifest.applicationManifestFingerprint, architecture);
  Object.assign(fixture.session, {
    architecture, component, serviceKey,
    handoffServiceControllerLocks: () => Object.freeze({ kind: 'service controller-locks' }),
    readManifest: () => ({ present: true, value: manifest }),
    readResourceProof: () => ({ present: true, value: { resourceProof: manifest.resourceProof, platformResourceFingerprint: 'c'.repeat(64) } }),
    readJournal: () => ({ entries: [{ phase: 'committed' }], pending: null }),
    readRetainedDeploymentEnvelope: (input) => {
      fixture.calls.push('retained');
      assert.deepEqual(input, { purpose: 'application', manifestFingerprint: manifest.applicationManifestFingerprint });
      return retained;
    },
    readPublicationReceipt: () => assert.fail('Linux status metadata must not acquire physical publication authority'),
    close: () => fixture.calls.push('close'),
  });
  const probe = {
    platformPhase: 'final', resourceFingerprint: 'c'.repeat(64),
    service: 'stopped', activation: 'enabled', tree: 'empty',
  };
  return { ...fixture, target, manifest, retained, probe };
}

function linuxApplicationManifest({
  manifestFingerprint = '5'.repeat(64),
  archiveSha256 = 'a'.repeat(64),
  entrypoint = 'bot/src/bot.js',
  treeFingerprint = 'b'.repeat(64),
  releaseSequence = 1,
  compatibilityFingerprint = 'c'.repeat(64),
} = {}) {
  return Object.freeze({
    target: Object.freeze({ platform: 'linux', architecture: 'x64' }),
    manifestFingerprint,
    archive: Object.freeze({ sha256: archiveSha256 }),
    entrypoints: Object.freeze({ bot: entrypoint }),
    inventory: Object.freeze({ treeFingerprint }),
    releaseSequence,
    compatibilityFingerprint,
  });
}

function linuxLocationPath(manifest, component = 'bot') {
  return `/opt/gjc-remote/releases/${manifest.archive.sha256}/${manifest.entrypoints[component]}`;
}

function linuxLocationIntent(manifest, component = 'bot') {
  const fields = {
    schemaVersion: 1,
    rootKind: 'releases',
    artifactFingerprint: manifest.archive.sha256,
    relativePath: manifest.entrypoints[component],
    absoluteRoot: '/opt/gjc-remote/releases',
    absolutePath: linuxLocationPath(manifest, component),
    anchorIdentityFingerprint: 'd'.repeat(64),
    missingSegments: ['releases', manifest.archive.sha256, ...manifest.entrypoints[component].split('/')],
    existingDirectoryIdentity: null,
    writes: 0,
  };
  return Object.freeze({ ...fields, intentFingerprint: canonicalJsonHash(fields) });
}

function linuxApplicationPublication(manifest, {
  component = 'bot',
  rootInode = '1',
  parentInode = `${rootInode}0`,
  fileInode = `${rootInode}1`,
  absolutePath = linuxLocationPath(manifest, component),
  fileSha256 = 'e'.repeat(64),
} = {}) {
  const rootIdentity = Object.freeze({
    profile: 'service-release-directory', kind: 'linux-service-object-v1',
    device: '1', inode: rootInode, mode: 0o40750,
    owner: roles.system.value, securitySha256: '7'.repeat(64),
  });
  const directoryIdentity = Object.freeze({ ...rootIdentity, inode: parentInode });
  const fileIdentity = Object.freeze({
    ...rootIdentity, profile: 'service-release-file', inode: fileInode, mode: 0o100440,
  });
  const binding = Object.freeze(buildServiceArtifactBinding({
    artifactKind: 'application', rootKind: 'releases', artifactFingerprint: manifest.archive.sha256,
    manifestFingerprint: manifest.manifestFingerprint, treeFingerprint: manifest.inventory.treeFingerprint,
    directoryIdentity: rootIdentity, directoryIdentityFingerprint: canonicalJsonHash(rootIdentity),
  }, 'linux'));
  const location = Object.freeze({
    binding, schemaVersion: 1, publishedPath: manifest.entrypoints[component], absolutePath,
    directoryIdentity, fileIdentity, fileSha256, writes: 0,
  });
  return Object.freeze({ binding, locations: Object.freeze([location]) });
}

function linuxPublicationWithBinding(publication, binding = publication.binding) {
  const observedBinding = Object.freeze({
    ...binding, directoryIdentity: Object.freeze({ ...binding.directoryIdentity }),
  });
  return Object.freeze({
    binding: observedBinding,
    locations: Object.freeze(publication.locations.map((location) => Object.freeze({
      ...location, binding: observedBinding,
      directoryIdentity: Object.freeze({ ...location.directoryIdentity }),
      fileIdentity: Object.freeze({ ...location.fileIdentity }),
    }))),
  });
}

function windowsApplicationManifest({
  manifestFingerprint = '5'.repeat(64),
  archiveSha256 = 'a'.repeat(64),
  entrypoint = 'bot/src/bot.js',
  treeFingerprint = 'b'.repeat(64),
  releaseSequence = 1,
  compatibilityFingerprint = 'c'.repeat(64),
} = {}) {
  return Object.freeze({
    target: Object.freeze({ platform: 'win32', architecture: 'x64' }),
    manifestFingerprint,
    archive: Object.freeze({ sha256: archiveSha256 }),
    entrypoints: Object.freeze({ bot: entrypoint }),
    inventory: Object.freeze({ treeFingerprint }),
    releaseSequence,
    compatibilityFingerprint,
  });
}

function windowsLocationPath(manifest) {
  return `C:\\gjc-remote\\releases\\${manifest.archive.sha256}\\${manifest.entrypoints.bot.replaceAll('/', '\\')}`;
}

function windowsLocationIntent(manifest) {
  const absoluteRoot = 'C:\\gjc-remote\\releases';
  const absolutePath = windowsLocationPath(manifest);
  const fields = {
    schemaVersion: 1,
    rootKind: 'releases',
    artifactFingerprint: manifest.archive.sha256,
    relativePath: manifest.entrypoints.bot,
    absoluteRoot,
    absolutePath,
    anchorIdentityFingerprint: 'd'.repeat(64),
    missingSegments: [manifest.archive.sha256, ...manifest.entrypoints.bot.split('/')],
    existingDirectoryIdentity: null,
    writes: 0,
  };
  return Object.freeze({ ...fields, intentFingerprint: canonicalJsonHash(fields) });
}

// A complete Windows identity. The native reader returns the directory that
// contains the file, which is not the release root for a nested entrypoint.
function windowsIdentity(profile, fileId, fields = {}) {
  return Object.freeze({
    profile, kind: 'win32-service-object-v1', volumeSerial: '1'.repeat(16), fileId: fileId.repeat(32),
    attributes: profile === 'service-release-directory' ? 16 : 32, owner: 'S-1-5-21-1001', securitySha256: '3'.repeat(64),
    ...fields,
  });
}

function windowsApplicationPublication(manifest, {
  publishedPath = manifest.entrypoints.bot,
  absolutePath = windowsLocationPath(manifest),
  artifactFingerprint = manifest.archive.sha256,
  fileSha256 = 'e'.repeat(64),
  directory = {},
  file = {},
} = {}) {
  const directoryIdentity = windowsIdentity('service-release-directory', 'a');
  const containingIdentity = windowsIdentity('service-release-directory', 'b', directory);
  const fileIdentity = windowsIdentity('service-release-file', 'c', file);
  const binding = Object.freeze({
    schemaVersion: 1,
    kind: 'service-artifact-binding',
    artifactKind: 'application',
    rootKind: 'releases',
    artifactFingerprint,
    manifestFingerprint: manifest.manifestFingerprint,
    treeFingerprint: manifest.inventory.treeFingerprint,
    directoryIdentity,
    directoryIdentityFingerprint: 'f'.repeat(64),
    bindingFingerprint: '1'.repeat(64),
  });
  const location = Object.freeze({
    binding,
    schemaVersion: 1,
    publishedPath,
    absolutePath,
    directoryIdentity: containingIdentity,
    fileIdentity,
    fileSha256,
    writes: 0,
  });
  return Object.freeze({ binding, locations: Object.freeze([location]) });
}

function windowsShawlManifest({
  manifestFingerprint = '4'.repeat(64),
  sha256 = '8'.repeat(64),
  name = 'shawl.exe',
} = {}) {
  return Object.freeze({
    manifestFingerprint,
    executable: Object.freeze({ name, sha256 }),
  });
}

function windowsShawlPublication(manifest, { directory } = {}) {
  const directoryIdentity = windowsIdentity('service-release-directory', 'd');
  const fileIdentity = windowsIdentity('service-release-executable', 'e');
  const binding = Object.freeze({
    schemaVersion: 1,
    kind: 'service-artifact-binding',
    artifactKind: 'shawl',
    rootKind: 'shawl',
    artifactFingerprint: manifest.executable.sha256,
    manifestFingerprint: manifest.manifestFingerprint,
    treeFingerprint: null,
    directoryIdentity,
    directoryIdentityFingerprint: '9'.repeat(64),
    bindingFingerprint: '1'.repeat(64),
  });
  const location = Object.freeze({
    binding,
    schemaVersion: 1,
    publishedPath: manifest.executable.name,
    absolutePath: `C:\\gjc-remote\\supervisors\\shawl\\${manifest.executable.sha256}\\${manifest.executable.name}`,
    directoryIdentity: directory === undefined ? directoryIdentity : windowsIdentity('service-release-directory', 'd', directory),
    fileIdentity,
    fileSha256: manifest.executable.sha256,
    writes: 0,
  });
  return Object.freeze({ binding, locations: Object.freeze([location]) });
}

function recoveryTransaction(phase, operation = 'install', platform = 'linux') {
  const shawlManifestFingerprint = platform === 'win32' ? '9'.repeat(64) : null;
  const old = buildServiceOldProof({ disposition: 'absent', manifestFingerprint: null, resourceProof: null, applicationManifestFingerprint: null, shawlManifestFingerprint: null, serviceGeneration: 0, activation: 'disabled-not-startable' }, platform);
  const candidate = buildServiceCandidateProof({ disposition: 'release', applicationManifestFingerprint: 'a'.repeat(64), shawlManifestFingerprint, releaseSequence: 1, releaseTreeFingerprint: 'b'.repeat(64), compatibilityFingerprint: 'c'.repeat(64) }, platform);
  const transition = buildServiceTransitionProof({ oldFingerprint: old.oldFingerprint, candidateFingerprint: candidate.candidateFingerprint, expectedBeforeResourceFingerprint: null, expectedAfterResourceFingerprint: 'd'.repeat(64), platformResourceFingerprint: 'e'.repeat(64), platformState: buildServicePlatformState(platform, 'trial') }, platform);
  const final = buildServiceFinalProof({ disposition: 'stable', manifestFingerprint: 'f'.repeat(64), resourceProof: '1'.repeat(64), applicationManifestFingerprint: 'a'.repeat(64), shawlManifestFingerprint, serviceGeneration: 1, activation: 'enabled' }, platform);
  const prepared = buildServiceTransaction({ transactionId: 'tx-recover', transactionNonce: '2'.repeat(32), operation, component: 'bot', serviceKey: 'bot', platform, architecture: 'x64', serviceGeneration: 1, old, candidate, transition, final, phase: 'prepared', substep: 'none', previousJournalFingerprint: null });
  return phase === 'prepared' ? prepared : buildServiceTransaction({
    ...prepared,
    phase,
    substep: 'intent',
    previousJournalFingerprint: prepared.transactionFingerprint,
  });
}

function linuxAbsenceCommandResult(manager = {}, result = {}) {
  return {
    code: 0,
    stdout: Object.entries({ LoadState: 'not-found', ActiveState: 'inactive', SubState: 'dead', MainPID: '0', ...manager })
      .map(([key, value]) => `${key}=${value}\n`).join(''),
    stderr: '', writes: 0,
    ...result,
  };
}

function readOnlyFixture({ target = { component: 'bot' }, architecture = 'x64', absentStore = false, invoke = () => linuxAbsenceCommandResult() } = {}) {
  const calls = [];
  const managerCalls = [];
  const component = target.component;
  const serviceKey = serviceKeyForTarget(target);
  const session = {
    platform: 'linux', architecture, component, serviceKey, writes: 0,
    readManifest: () => ({ present: false, value: null }),
    readResourceProof: () => ({ present: false, value: null }),
    readStartupProof: () => ({ present: false, value: null }),
    readManualCleanup: () => ({ present: false, value: null }),
    readJournal: () => ({ entries: [], head: { present: false, value: null }, pending: null }),
    readRetainedDeploymentEnvelope: () => assert.fail('absent installation must not read retained metadata'),
    close: () => {},
  };
  const observeLinuxAbsence = (binding) => {
    assert.deepEqual(binding, { component, serviceKey });
    return observeLinuxServiceAbsence({ ...binding, invoke: (argv) => {
      managerCalls.push([...argv]);
      return invoke(argv, managerCalls.length);
    } });
  };
  return {
    calls, managerCalls, observeLinuxAbsence, session, store: { openReadOnly: () => absentStore ? null : session },
    serviceController: { probe: () => { calls.push('probe'); return { platformPhase: 'absent' }; } },
  };
}

test('status is read-only, bounded, and reports an absent service', async () => {
  const fixture = readOnlyFixture();
  const lifecycle = createServiceLifecycle({
    platform: 'linux', architecture: 'x64', store: fixture.store, serviceController: fixture.serviceController,
    observeLinuxAbsence: fixture.observeLinuxAbsence,
  });
  const receipt = await lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles });
  assert.equal(receipt.kind, 'service-status');
  assert.equal(receipt.ownership, 'absent');
  assert.equal(receipt.service, 'missing');
  assert.equal(receipt.activation, 'disabled-not-startable');
  assert.deepEqual(fixture.calls, []);
  assert.equal(fixture.managerCalls.length, 2);
  assert.equal(fixture.session.writes, 0);
});

test('status does not construct a mutation service controller when the store is absent', async () => {
  const fixture = readOnlyFixture({ absentStore: true });
  const lifecycle = createServiceLifecycle({
    platform: 'linux', architecture: 'x64', store: fixture.store,
    observeLinuxAbsence: fixture.observeLinuxAbsence,
    createServiceController: () => assert.fail('absence must not construct a mutation service controller'),
  });
  const receipt = await lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles });
  assert.equal(receipt.ownership, 'absent');
  assert.equal(receipt.writes, 0);
  assert.equal(fixture.managerCalls.length, 2);
});

for (const absentStore of [false, true]) {
  for (const component of ['bot', 'daemon']) {
    for (const architecture of ['x64', 'arm64']) {
      test(`Linux ${architecture} ${component} absence requires exact manager evidence (absent store=${absentStore})`, async () => {
        const target = component === 'bot' ? { component } : { component, hostId: 'Private Host/Identity' };
        const fixture = readOnlyFixture({ target, architecture, absentStore });
        let closes = 0;
        fixture.session.close = () => { closes += 1; };
        const lifecycle = createServiceLifecycle({
          platform: 'linux', architecture, store: fixture.store,
          observeLinuxAbsence: fixture.observeLinuxAbsence,
          createServiceController: () => assert.fail('absence must not acquire mutation-service controller authority'),
          acquisition: () => assert.fail('absence must not acquire release authority'),
        });
        const receipt = await lifecycle.status({ schemaVersion: 1, target, roles });
        const serviceKey = serviceKeyForTarget(target);
        const unit = component === 'bot' ? 'gjc-remote-bot.service' : `gjc-remote-daemon@${serviceKey}.service`;
        const expectedArgv = ['/usr/bin/systemctl', 'show', unit, '--property=LoadState,ActiveState,SubState,MainPID'];
        assert.deepEqual(fixture.managerCalls, [expectedArgv, expectedArgv]);
        assert.equal(JSON.stringify(fixture.managerCalls).includes('Private Host/Identity'), false);
        assert.equal(receipt.ownership, 'absent');
        assert.equal(receipt.service, 'missing');
        assert.equal(receipt.serviceKey, serviceKey);
        assert.equal(receipt.recovery, 'clean');
        assert.equal(receipt.tree, 'empty');
        assert.equal(receipt.writes, 0);
        assert.equal(closes, absentStore ? 0 : 1);
        assert.deepEqual(fixture.calls, []);
      });
    }
  }

  test(`Linux absence refuses unavailable observation authority (absent store=${absentStore})`, async () => {
    const fixture = readOnlyFixture({ absentStore });
    let closes = 0;
    fixture.session.close = () => { closes += 1; };
    const lifecycle = createServiceLifecycle({ platform: 'linux', architecture: 'x64', store: fixture.store,
      serviceController: fixture.serviceController });
    await assert.rejects(lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles }),
      (error) => error.code === 'SERVICE_PENDING' && error.writes === 0);
    assert.equal(closes, absentStore ? 0 : 1);
    assert.deepEqual(fixture.calls, []);
  });

  test(`Linux absence compares complete property values, not output order or terminal newline (absent store=${absentStore})`, async () => {
    const fixture = readOnlyFixture({ absentStore, invoke: (_argv, probe) => probe === 1 ? linuxAbsenceCommandResult()
      : linuxAbsenceCommandResult({}, { stdout: 'MainPID=0\nSubState=dead\nActiveState=inactive\nLoadState=not-found' }) });
    const lifecycle = createServiceLifecycle({ platform: 'linux', architecture: 'x64', store: fixture.store,
      observeLinuxAbsence: fixture.observeLinuxAbsence });
    assert.equal((await lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles })).service, 'missing');
    assert.equal(fixture.managerCalls.length, 2);
  });

  for (const primary of [Object.freeze(lifecycleStoreError('SERVICE_ABORTED', 'status')), undefined, null, false, 0, '']) {
    test(`Linux manager failure preserves exact primary ${String(primary)} and closes once (absent store=${absentStore})`, async () => {
      const fixture = readOnlyFixture({ absentStore, invoke: (_argv, probe) => {
        if (probe === 2) throw primary;
        return linuxAbsenceCommandResult();
      } });
      let closes = 0;
      fixture.session.close = () => { closes += 1; throw new Error('secondary cleanup'); };
      const lifecycle = createServiceLifecycle({ platform: 'linux', architecture: 'x64', store: fixture.store,
        observeLinuxAbsence: fixture.observeLinuxAbsence });
      await lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles }).then(
        () => assert.fail('manager failure must not yield missing'),
        (error) => assert.strictEqual(error, primary),
      );
      assert.equal(fixture.managerCalls.length, 2);
      assert.equal(closes, absentStore ? 0 : 1);
      assert.equal(getServiceCleanupEvidenceInternal(lifecycle).hasPrimary, true);
    });
  }

  for (const field of ['stdout', 'manager', 'MainPID']) {
    test(`Linux absence refuses ${field} accessors without evaluating them (absent store=${absentStore})`, async () => {
      let reads = 0;
      const accessor = { enumerable: true, get() { reads += 1; throw new Error('private accessor'); } };
      const result = linuxAbsenceCommandResult();
      if (field === 'stdout') Object.defineProperty(result, field, accessor);
      const fixture = readOnlyFixture({ absentStore, invoke: () => result });
      const lifecycle = createServiceLifecycle({ platform: 'linux', architecture: 'x64', store: fixture.store,
        observeLinuxAbsence: async (binding) => {
          const observed = { ...await fixture.observeLinuxAbsence(binding) };
          if (field === 'manager') Object.defineProperty(observed, field, accessor);
          if (field === 'MainPID') {
            observed.manager = { ...observed.manager };
            Object.defineProperty(observed.manager, field, accessor);
          }
          return observed;
        } });
      await assert.rejects(lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles }),
        (error) => error.code === (field === 'stdout' ? 'SERVICE_IO_FAILED' : 'SERVICE_PENDING') && error.writes === 0);
      assert.equal(reads, 0);
    });
  }

  for (const [name, result, code, expectedWrites = 0] of [
    ['foreign stopped unit', linuxAbsenceCommandResult({ LoadState: 'loaded' }), 'SERVICE_PENDING'],
    ['foreign masked unit', linuxAbsenceCommandResult({ LoadState: 'masked' }), 'SERVICE_PENDING'],
    ['unknown load state', linuxAbsenceCommandResult({ LoadState: 'future-state' }), 'SERVICE_PENDING'],
    ['active unit', linuxAbsenceCommandResult({ ActiveState: 'active', SubState: 'running', MainPID: '73' }), 'SERVICE_PENDING'],
    ['failed unit', linuxAbsenceCommandResult({ ActiveState: 'failed' }), 'SERVICE_PENDING'],
    ['unknown active state', linuxAbsenceCommandResult({ ActiveState: 'future-state' }), 'SERVICE_PENDING'],
    ['unknown substate', linuxAbsenceCommandResult({ SubState: 'future-state' }), 'SERVICE_PENDING'],
    ['nonzero pid', linuxAbsenceCommandResult({ MainPID: '73' }), 'SERVICE_PENDING'],
    ['noncanonical pid', linuxAbsenceCommandResult({ MainPID: '00' }), 'SERVICE_PENDING'],
    ['missing property', linuxAbsenceCommandResult({}, { stdout: 'LoadState=not-found\nActiveState=inactive\nSubState=dead\n' }), 'SERVICE_IO_FAILED'],
    ['duplicate property', linuxAbsenceCommandResult({}, { stdout: `${linuxAbsenceCommandResult().stdout}MainPID=0\n` }), 'SERVICE_IO_FAILED'],
    ['unknown property', linuxAbsenceCommandResult({ UnknownState: 'missing' }), 'SERVICE_IO_FAILED'],
    ['empty response', linuxAbsenceCommandResult({}, { stdout: '' }), 'SERVICE_IO_FAILED'],
    ['malformed response', linuxAbsenceCommandResult({}, { stdout: 'not-found\n' }), 'SERVICE_IO_FAILED'],
    ['oversized response', linuxAbsenceCommandResult({}, { stdout: 'x'.repeat(64 * 1024 + 1) }), 'SERVICE_IO_FAILED'],
    ['not-found exit without properties', linuxAbsenceCommandResult({}, { code: 4, stdout: '' }), 'SERVICE_IO_FAILED'],
    ['nonzero exit with properties', linuxAbsenceCommandResult({}, { code: 4 }), 'SERVICE_IO_FAILED'],
    ['manager diagnostic', linuxAbsenceCommandResult({}, { stderr: 'private manager diagnostic' }), 'SERVICE_IO_FAILED'],
    ['nonzero writes', linuxAbsenceCommandResult({}, { writes: 3 }), 'SERVICE_IO_FAILED', 3],
    ['nonzero writes with malformed properties', linuxAbsenceCommandResult({}, { writes: 5, stdout: '' }), 'SERVICE_IO_FAILED', 5],
    ['nonzero writes with unknown result field', linuxAbsenceCommandResult({}, { writes: 7, settled: true }), 'SERVICE_IO_FAILED', 7],
    ['largest exact write count', linuxAbsenceCommandResult({}, { writes: Number.MAX_SAFE_INTEGER }), 'SERVICE_IO_FAILED', Number.MAX_SAFE_INTEGER],
    ['unknown result field', linuxAbsenceCommandResult({}, { settled: true }), 'SERVICE_IO_FAILED'],
    ['absent command result', null, 'SERVICE_IO_FAILED'],
  ]) {
    for (const failedProbe of [1, 2]) {
      test(`Linux absence rejects ${name} on observation ${failedProbe} (absent store=${absentStore})`, async () => {
        const fixture = readOnlyFixture({ absentStore,
          invoke: (_argv, probe) => probe === failedProbe ? result : linuxAbsenceCommandResult() });
        let closes = 0;
        fixture.session.close = () => { closes += 1; };
        const lifecycle = createServiceLifecycle({ platform: 'linux', architecture: 'x64', store: fixture.store,
          observeLinuxAbsence: fixture.observeLinuxAbsence,
          createServiceController: () => assert.fail('unknown/foreign units must not reach a mutation service controller') });
        const receipt = await runServiceCli({
          argv: ['status'], input: canonicalJsonBytes({ schemaVersion: 1, target: { component: 'bot' }, roles }),
          platform: 'linux', architecture: 'x64', lifecycle,
        });
        assert.equal(receipt.status, 'refused');
        assert.equal(receipt.code, code);
        assert.equal(receipt.writes, expectedWrites);
        assert.equal(receipt.ambiguous, expectedWrites > 0);
        assert.deepEqual(JSON.parse(serviceReceiptBytes(receipt).toString('utf8')), receipt);
        assert.equal(fixture.managerCalls.length, failedProbe);
        assert.equal(closes, absentStore ? 0 : 1);
        assert.equal(JSON.stringify(receipt).includes('private manager diagnostic'), false);
      });
    }
  }

  for (const [name, change, code, expectedWrites = 0] of [
    ['other component', (value) => ({ ...value, component: 'daemon' }), 'SERVICE_SCOPE_MISMATCH'],
    ['other target', (value) => ({ ...value, serviceKey: 'other' }), 'SERVICE_SCOPE_MISMATCH'],
    ['unknown envelope field', (value) => ({ ...value, state: 'missing' }), 'SERVICE_PENDING'],
    ['missing manager field', (value) => ({ ...value, manager: { LoadState: 'not-found' } }), 'SERVICE_PENDING'],
    ['extra manager field', (value) => ({ ...value, manager: { ...value.manager, UnknownState: 'missing' } }), 'SERVICE_PENDING'],
    ['foreign manager', (value) => ({ ...value, manager: { ...value.manager, LoadState: 'loaded' } }), 'SERVICE_PENDING'],
    ['nonzero writes', (value) => ({ ...value, writes: 3 }), 'SERVICE_PENDING', 3],
    ['nonzero writes with malformed manager', (value) => ({ ...value, writes: 5, manager: null }), 'SERVICE_PENDING', 5],
    ['nonzero writes with unknown envelope field', (value) => ({ ...value, writes: 7, state: 'missing' }), 'SERVICE_PENDING', 7],
    ['largest exact write count', (value) => ({ ...value, writes: Number.MAX_SAFE_INTEGER }), 'SERVICE_PENDING', Number.MAX_SAFE_INTEGER],
    ['missing receipt', () => null, 'SERVICE_PENDING'],
  ]) {
    test(`Linux absence rejects ${name} observer evidence (absent store=${absentStore})`, async () => {
      const fixture = readOnlyFixture({ absentStore });
      const lifecycle = createServiceLifecycle({ platform: 'linux', architecture: 'x64', store: fixture.store,
        observeLinuxAbsence: async (binding) => change(await fixture.observeLinuxAbsence(binding)) });
      const receipt = await runServiceCli({
        argv: ['status'], input: canonicalJsonBytes({ schemaVersion: 1, target: { component: 'bot' }, roles }),
        platform: 'linux', architecture: 'x64', lifecycle,
      });
      assert.equal(receipt.status, 'refused');
      assert.equal(receipt.code, code);
      assert.equal(receipt.writes, expectedWrites);
      assert.equal(receipt.ambiguous, expectedWrites > 0);
      assert.deepEqual(JSON.parse(serviceReceiptBytes(receipt).toString('utf8')), receipt);
    });
  }

  test(`Windows empty-store status does not acquire Linux manager authority (absent store=${absentStore})`, async () => {
    const fixture = readOnlyFixture({ absentStore });
    fixture.session.platform = 'win32';
    const lifecycle = createServiceLifecycle({ platform: 'win32', architecture: 'x64', store: fixture.store,
      observeLinuxAbsence: () => assert.fail('Windows must not query Linux manager'),
      createServiceController: () => assert.fail('Windows empty-store behavior is unchanged') });
    const receipt = await lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles: windowsRoles });
    assert.equal(receipt.ownership, 'absent');
    assert.equal(receipt.service, 'missing');
    assert.equal(receipt.writes, 0);
    assert.deepEqual(fixture.managerCalls, []);
  });
}

for (const [record, code] of [['readStartupProof', 'SERVICE_PENDING'], ['readManualCleanup', 'SERVICE_MANUAL_CLEANUP']]) {
  test(`Linux journal-empty store cannot hide ${record} evidence behind manager absence`, async () => {
    const fixture = readOnlyFixture();
    fixture.session[record] = () => ({ present: true, value: {} });
    let closes = 0;
    fixture.session.close = () => { closes += 1; };
    const lifecycle = createServiceLifecycle({ platform: 'linux', architecture: 'x64', store: fixture.store,
      observeLinuxAbsence: fixture.observeLinuxAbsence });
    await assert.rejects(lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles }),
      (error) => error.code === code && error.writes === 0);
    assert.equal(closes, 1);
    assert.deepEqual(fixture.managerCalls, []);
  });
}

test('Linux bootstrapped session stays open through both awaited manager observations', async () => {
  let release;
  const gated = new Promise((resolve) => { release = resolve; });
  let entered;
  const started = new Promise((resolve) => { entered = resolve; });
  const fixture = readOnlyFixture({ invoke: async (_argv, probe) => {
    if (probe === 2) { entered(); await gated; }
    return linuxAbsenceCommandResult();
  } });
  let closes = 0;
  fixture.session.close = () => { closes += 1; };
  const lifecycle = createServiceLifecycle({ platform: 'linux', architecture: 'x64', store: fixture.store,
    observeLinuxAbsence: fixture.observeLinuxAbsence });
  const pending = lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles });
  await started;
  assert.equal(closes, 0);
  release();
  assert.equal((await pending).service, 'missing');
  assert.equal(closes, 1);
});

for (const architecture of ['x64', 'arm64']) {
  test(`Linux ${architecture} production status composes the worker command transport for absent stores`, async () => {
    const calls = [];
    const native = Object.fromEntries(serviceCapabilities.map((name) => [name, () => assert.fail(`unexpected native authority: ${name}`)]));
    native.open_service_root = (...args) => { calls.push(args); return null; };
    const chunks = [];
    const result = await runServiceEntrypoint({
      argv: ['status'], input: canonicalJsonBytes({ schemaVersion: 1, target: { component: 'bot' }, roles }),
      platform: 'linux', architecture,
      stdout: new Writable({ write(bytes, _encoding, callback) { chunks.push(Buffer.from(bytes)); callback(); } }),
      lifecycleOptions: {
        native,
        invoke: (argv) => { calls.push([...argv]); return linuxAbsenceCommandResult(); },
        observeApplication: () => assert.fail('status must not acquire startup authority'),
        planResource: () => assert.fail('status must not acquire planner authority'),
      },
    });
    const expectedArgv = ['/usr/bin/systemctl', 'show', 'gjc-remote-bot.service', '--property=LoadState,ActiveState,SubState,MainPID'];
    assert.deepEqual(calls, [['control', 'read-existing'], expectedArgv, expectedArgv]);
    assert.equal(result.delivery, 'accepted');
    assert.equal(result.exitCode, EXIT_CODES.ok);
    assert.equal(result.receipt.status, 'ok');
    assert.equal(result.receipt.receipt.service, 'missing');
    assert.equal(result.receipt.writes, 0);
    assert.deepEqual(JSON.parse(Buffer.concat(chunks).toString('utf8')), result.receipt);
  });
}

test('status derives owned state from matching durable metadata and never reads an undefined absence fallback', async () => {
  const manifestFingerprint = 'a'.repeat(64);
  const resourceProof = 'b'.repeat(64);
  const platformResourceFingerprint = 'c'.repeat(64);
  const manifest = {
    component: 'bot', serviceKey: 'bot', platform: 'linux', architecture: 'x64', serviceGeneration: 3,
    manifestFingerprint, resourceProof, applicationManifestFingerprint: 'd'.repeat(64),
    roles, rolesFingerprint: serviceRolesFingerprint(roles, 'linux'),
  };
  const resource = {
    resourceProof, platformResourceFingerprint,
  };
  const session = {
    platform: 'linux', architecture: 'x64', component: 'bot', serviceKey: 'bot', writes: 0,
    readManifest: () => ({ present: true, value: manifest }),
    readRetainedDeploymentEnvelope: (input) => {
      assert.deepEqual(input, { purpose: 'application', manifestFingerprint: manifest.applicationManifestFingerprint });
      return retainedApplicationMetadata(manifest.applicationManifestFingerprint);
    },
    readResourceProof: () => ({ present: true, value: resource }),
    readStartupProof: () => ({ present: false, value: null }),
    readManualCleanup: () => ({ present: false, value: null }),
    readJournal: () => ({ entries: [{ phase: 'committed' }], head: { present: true, value: { phase: 'committed' } }, pending: null }),
    close: () => {},
  };
  const lifecycle = createServiceLifecycle({
    platform: 'linux', architecture: 'x64', store: { openReadOnly: () => session },
    serviceController: { probe: () => ({ platformPhase: 'final', resourceFingerprint: platformResourceFingerprint, service: 'stopped', activation: 'enabled', tree: 'empty' }) },
  });
  const receipt = await lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles });
  assert.equal(receipt.ownership, 'owned');
  assert.equal(receipt.serviceGeneration, 3);
  assert.equal(receipt.manifestFingerprint, manifestFingerprint);
  assert.equal(receipt.resourceProof, resourceProof);
  assert.equal(receipt.service, 'stopped');
  assert.equal(receipt.activation, 'enabled');
  assert.equal(receipt.tree, 'empty');
  assert.equal(receipt.startupEvidence, 'unavailable');
});

test('status does not promote persisted startup proof when the live service is stopped', async () => {
  const manifestFingerprint = 'e'.repeat(64);
  const resourceProof = 'f'.repeat(64);
  const platformResourceFingerprint = '1'.repeat(64);
  const manifest = {
    component: 'bot', serviceKey: 'bot', platform: 'linux', architecture: 'x64', serviceGeneration: 4,
    manifestFingerprint, resourceProof, applicationManifestFingerprint: '2'.repeat(64),
    roles, rolesFingerprint: serviceRolesFingerprint(roles, 'linux'),
  };
  const resource = { resourceProof, platformResourceFingerprint };
  const startup = {
    serviceGeneration: 4, resourceProof,
    applicationManifestFingerprint: manifest.applicationManifestFingerprint,
    bootFingerprint: canonicalJsonHash({ kind: 'linux-boot/v1', bootId: 'boot-1' }), expiresAtMs: 10_000,
  };
  const session = {
    platform: 'linux', architecture: 'x64', component: 'bot', serviceKey: 'bot', writes: 0,
    readManifest: () => ({ present: true, value: manifest }),
    readRetainedDeploymentEnvelope: (input) => {
      assert.deepEqual(input, { purpose: 'application', manifestFingerprint: manifest.applicationManifestFingerprint });
      return retainedApplicationMetadata(manifest.applicationManifestFingerprint);
    },
    readResourceProof: () => ({ present: true, value: resource }),
    readStartupProof: () => ({ present: true, value: startup }),
    readManualCleanup: () => ({ present: false, value: null }),
    readJournal: () => ({ entries: [{ phase: 'committed' }], head: { present: true, value: { phase: 'committed' } }, pending: null }),
    close: () => {},
  };
  const lifecycle = createServiceLifecycle({
    platform: 'linux', architecture: 'x64', clock: () => 100,
    store: { openReadOnly: () => session },
    serviceController: { probe: () => ({ platformPhase: 'final', resourceFingerprint: platformResourceFingerprint, bootId: 'boot-1', service: 'stopped', activation: 'enabled', tree: 'empty' }) },
  });
  const receipt = await lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles });
  assert.equal(receipt.service, 'stopped');
  assert.equal(receipt.tree, 'empty');
  assert.equal(receipt.startupEvidence, 'historical-current-epoch');
});

for (const [component, architecture] of [['bot', 'x64'], ['bot', 'arm64'], ['daemon', 'x64'], ['daemon', 'arm64']]) {
  test(`Linux ${component} status hydrates only retained signed metadata for ${architecture}, independent of protected configuration`, async () => {
    const fixture = installedLinuxStatusFixture(architecture, component);
    const lifecycle = createServiceLifecycle({
      platform: 'linux', architecture, store: fixture.store,
      createServiceController: (input) => {
        fixture.calls.push('service-controller');
        assert.deepEqual(Object.keys(input.release).sort(), ['applicationManifestFingerprint', 'manifest']);
        assert.equal(Object.isFrozen(input.release), true);
        assert.equal(input.release.manifest, fixture.retained.manifest);
        assert.equal(input.release.applicationManifestFingerprint, fixture.manifest.applicationManifestFingerprint);
        assert.equal(input.release.manifest.entrypoints[component], `${component}/src/${component}.js`);
        assert.equal(input.publicationReceipts, null);
        assert.equal(input.request.configuration, fixture.manifest.configuration);
        assert.equal(serviceConfigurationFingerprint(input.request.configuration, { component, platform: 'linux' }), fixture.manifest.configurationFingerprint);
        assert.equal(Object.hasOwn(input.release.manifest, 'configuration'), false);
        return { probe: () => {
          fixture.calls.push('probe');
          return fixture.probe;
        } };
      },
    });
    const receipt = await lifecycle.status({ schemaVersion: 1, target: fixture.target, roles });
    assert.equal(receipt.ownership, 'owned');
    assert.equal(receipt.writes, 0);
    assert.equal(fixture.session.writes, 0);
    assert.deepEqual(fixture.calls, ['retained', 'service-controller', 'probe', 'probe', 'close']);
  });
}

for (const [name, change, code] of [
  ['missing reader', (f) => { delete f.session.readRetainedDeploymentEnvelope; }, 'SERVICE_PENDING'],
  ['missing metadata', (f) => { f.session.readRetainedDeploymentEnvelope = () => null; }, 'SERVICE_PENDING'],
  ['empty manifest', (f) => { f.session.readRetainedDeploymentEnvelope = () => ({ ...f.retained, manifest: {} }); }, 'SERVICE_PENDING'],
  ['raw manifest result', (f) => { f.session.readRetainedDeploymentEnvelope = () => f.retained.manifest; }, 'SERVICE_PENDING'],
  ['wrapped metadata', (f) => { f.session.readRetainedDeploymentEnvelope = () => ({ value: f.retained }); }, 'SERVICE_PENDING'],
  ['wrong purpose', (f) => { f.session.readRetainedDeploymentEnvelope = () => ({ ...f.retained, purpose: 'shawl' }); }, 'SERVICE_PENDING'],
  ['reader fingerprint mismatch', (f) => { f.session.readRetainedDeploymentEnvelope = () => ({ ...f.retained, manifestFingerprint: 'e'.repeat(64) }); }, 'SERVICE_PENDING'],
  ['manifest fingerprint mismatch', (f) => { f.session.readRetainedDeploymentEnvelope = () => ({ ...f.retained, manifest: { ...f.retained.manifest, manifestFingerprint: 'e'.repeat(64) } }); }, 'SERVICE_PENDING'],
  ['invalid protected fingerprint', (f) => { f.manifest.applicationManifestFingerprint = null; }, 'SERVICE_PENDING'],
  ['missing signed tuple', (f) => { f.session.readRetainedDeploymentEnvelope = () => ({ ...f.retained, manifest: { ...f.retained.manifest, target: undefined } }); }, 'SERVICE_SCOPE_MISMATCH'],
  ['platform mismatch', (f) => { f.session.readRetainedDeploymentEnvelope = () => ({ ...f.retained, manifest: { ...f.retained.manifest, target: { platform: 'win32', architecture: 'x64' } } }); }, 'SERVICE_SCOPE_MISMATCH'],
  ['architecture mismatch', (f) => { f.session.readRetainedDeploymentEnvelope = () => ({ ...f.retained, manifest: { ...f.retained.manifest, target: { platform: 'linux', architecture: 'arm64' } } }); }, 'SERVICE_SCOPE_MISMATCH'],
  ['missing selected component', (f) => { f.session.readRetainedDeploymentEnvelope = () => ({ ...f.retained, manifest: { ...f.retained.manifest, entrypoints: { daemon: 'daemon/src/daemon.js' } } }); }, 'SERVICE_SCOPE_MISMATCH'],
  ['nonrelative selected entrypoint', (f) => { f.session.readRetainedDeploymentEnvelope = () => ({ ...f.retained, manifest: { ...f.retained.manifest, entrypoints: { bot: '/untrusted/bot.js' } } }); }, 'SERVICE_SCOPE_MISMATCH'],
  ['protected component mismatch', (f) => { f.manifest.component = 'daemon'; }, 'SERVICE_SCOPE_MISMATCH'],
  ['protected service-key mismatch', (f) => { f.manifest.serviceKey = 'd'.repeat(64); }, 'SERVICE_SCOPE_MISMATCH'],
  ['protected platform mismatch', (f) => { f.manifest.platform = 'win32'; }, 'SERVICE_SCOPE_MISMATCH'],
  ['protected architecture mismatch', (f) => { f.manifest.architecture = 'arm64'; }, 'SERVICE_SCOPE_MISMATCH'],
]) {
  test(`Linux status refuses ${name} before service controller construction and closes without writes`, async () => {
    const fixture = installedLinuxStatusFixture();
    change(fixture);
    const lifecycle = createServiceLifecycle({
      platform: 'linux', architecture: 'x64', store: fixture.store,
      createServiceController: () => assert.fail('unauthenticated metadata must not reach a service controller'),
    });
    await assert.rejects(lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles }),
      (error) => error.code === code && error.writes === 0);
    assert.equal(fixture.calls.filter((call) => call === 'close').length, 1);
    assert.equal(fixture.session.writes, 0);
  });
}

for (const cleanupFails of [false, true]) {
  test(`Linux status preserves retained signature-reader refusal and cleanup evidence (cleanup fails=${cleanupFails})`, async () => {
    const fixture = installedLinuxStatusFixture();
    const primary = Object.freeze(lifecycleStoreError('SERVICE_MANUAL_CLEANUP', 'read_retained_deployment_envelope', 0, true));
    const descriptors = Object.getOwnPropertyDescriptors(primary);
    fixture.session.readRetainedDeploymentEnvelope = () => { throw primary; };
    fixture.session.close = () => {
      fixture.calls.push('close');
      if (cleanupFails) throw new Error('private cleanup detail');
    };
    const lifecycle = createServiceLifecycle({
      platform: 'linux', architecture: 'x64', store: fixture.store,
      createServiceController: () => assert.fail('signature-reader refusal must precede the service controller'),
    });
    await assert.rejects(lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles }), (error) => error === primary);
    assert.deepEqual(Object.getOwnPropertyDescriptors(primary), descriptors);
    assert.deepEqual(fixture.calls, ['close']);
    assert.equal(fixture.session.writes, 0);
    const evidence = getServiceCleanupEvidenceInternal(lifecycle);
    assert.equal(evidence.hasPrimary, true);
    assert.equal(evidence.writes, 0);
    assert.equal(evidence.cleanup?.attemptedUnconfirmed ?? 0, cleanupFails ? 1 : 0);
  });
}

for (const changeBytes of [false, true]) {
  test(`Linux status pins both probes after one metadata hydration (changed bytes=${changeBytes})`, async () => {
    const fixture = installedLinuxStatusFixture();
    const snapshot = { ...fixture.probe, objects: { bot: { bytes: Buffer.from('unit'), identity: { inode: '1' } } } };
    let probes = 0;
    const lifecycle = createServiceLifecycle({
      platform: 'linux', architecture: 'x64', store: fixture.store,
      createServiceController: ({ release }) => {
        assert.equal(release.manifest, fixture.retained.manifest);
        return { probe: async () => {
          probes += 1;
          if (probes === 2 && changeBytes) snapshot.objects.bot.bytes[0] ^= 1;
          return snapshot;
        } };
      },
    });
    const pending = lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles });
    if (changeBytes) await assert.rejects(pending, (error) => error.code === 'SERVICE_PENDING' && error.writes === 0);
    else assert.equal((await pending).ownership, 'owned');
    assert.equal(probes, 2);
    assert.deepEqual(fixture.calls, ['retained', 'close']);
    assert.equal(fixture.session.writes, 0);
  });
}

for (const platformPhase of ['final', 'trial', 'final-restart-armed']) {
  test(`Linux status does not infer runtime from configuration-only phase ${platformPhase}`, async () => {
    const fixture = readOnlyFixture();
    fixture.session.readJournal = () => ({ entries: [{ phase: 'committed' }], pending: null });
    const lifecycle = createServiceLifecycle({
      platform: 'linux', architecture: 'x64', store: fixture.store,
      serviceController: { probe: () => ({ platformPhase }) },
    });
    const result = await runServiceCli({
      argv: ['status'], input: canonicalJsonBytes({ schemaVersion: 1, target: { component: 'bot' }, roles }),
      platform: 'linux', architecture: 'x64', lifecycle,
    });
    assert.equal(result.status, 'ok');
    assert.equal(result.receipt.service, 'unknown');
    assert.equal(result.receipt.ownership, 'foreign');
    assert.equal(result.receipt.recovery, 'manual-cleanup');
    assert.equal(result.writes, 0);
    assert.deepEqual(JSON.parse(serviceReceiptBytes(result).toString('utf8')), result);
  });
}

test('rollback refuses before service controller construction when retained publication authority is unavailable', async () => {
  const calls = [];
  const currentManifestFingerprint = '4'.repeat(64);
  const predecessorManifestFingerprint = '5'.repeat(64);
  const resourceProof = '6'.repeat(64);
  const configuration = {
    runtimePath: '/runtime', workingDirectory: '/work', homeDirectory: '/home', logDirectory: '/log',
    channelsConfig: '/channels', expectedHostSetFingerprint: '7'.repeat(64), expectedHostCount: 0,
  };
  const current = {
    component: 'bot', serviceKey: 'bot', platform: 'linux', architecture: 'x64', serviceGeneration: 2,
    manifestFingerprint: currentManifestFingerprint, resourceProof, applicationManifestFingerprint: '8'.repeat(64),
    roles, rolesFingerprint: serviceRolesFingerprint(roles, 'linux'),
    configuration, configurationFingerprint: serviceConfigurationFingerprint(configuration, { component: 'bot', platform: 'linux' }),
  };
  const session = {
    platform: 'linux', architecture: 'x64', component: 'bot', serviceKey: 'bot', writes: 0,
    readManifest: () => ({ present: true, value: current }),
    readResourceProof: () => ({ present: true, value: { resourceProof, platformResourceFingerprint: '9'.repeat(64), rolesFingerprint: current.rolesFingerprint, configurationFingerprint: current.configurationFingerprint } }),
    readReferences: () => ({ present: true, value: { previous: { serviceGeneration: 1, artifacts: [{ artifactKind: 'application', manifestFingerprint: predecessorManifestFingerprint }] } } }),
    readSiblingReferences: () => [],
    readJournal: () => ({ entries: [{ phase: 'committed' }], head: { present: true, value: { phase: 'committed' } }, pending: null }),
    readManualCleanup: () => ({ present: false, value: null }),
    readStartupProof: () => ({ present: false, value: null }),
    readRetainedDeploymentEnvelope: () => ({ manifest: linuxApplicationManifest({
      manifestFingerprint: predecessorManifestFingerprint, treeFingerprint: 'a'.repeat(64),
      compatibilityFingerprint: 'b'.repeat(64),
    }) }),
    readPublicationReceipt: () => ({ artifactKind: 'application', manifestFingerprint: predecessorManifestFingerprint }),
    acceptProvisionalMetadata: () => { calls.push('provisional'); },
    publishCurrentMetadata: () => { calls.push('publish'); },
    close: () => {},
  };
  const lifecycle = createServiceLifecycle({
    platform: 'linux', architecture: 'x64', native: {}, store: { openMutation: () => session },
    serviceController: { probe: () => calls.push('probe') }, observeApplication: () => {}, planResource: () => { calls.push('plan'); },
  });
  const request = {
    schemaVersion: 1, target: { component: 'bot' }, roles,
    expected: { serviceGeneration: 2, resourceProof, currentManifestFingerprint, predecessorManifestFingerprint },
    acceptServiceDisruption: true,
  };
  await assert.rejects(lifecycle.rollback(request), (error) => error.code === 'SERVICE_PENDING');
  assert.deepEqual(calls, []);
  assert.equal(session.writes, 0);
});

test('unknown operation and extra status fields refuse before opening the store', async () => {
  let opened = false;
  const lifecycle = createServiceLifecycle({
    platform: 'linux', architecture: 'x64', store: { openReadOnly: () => { opened = true; throw new Error('unexpected'); } }, serviceController: { probe: () => ({ platformPhase: 'absent' }) },
  });
  await assert.rejects(lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles, extra: true }), (error) => error.code === 'SERVICE_INVALID');
  await assert.rejects(lifecycle.run('bogus', {}), (error) => error.code === 'SERVICE_INVALID');
  assert.equal(opened, false);
});

test('Windows rollback retains its authenticated Shawl publication through release planning', async () => {
  const calls = [];
  const stoppedAtPlanner = new Error('fixture stops before mutation');
  const configuration = {
    runtimePath: 'C:/runtime', workingDirectory: 'C:/work', homeDirectory: 'C:/home',
    logDirectory: 'C:/log', channelsConfig: 'C:/channels',
    expectedHostSetFingerprint: '7'.repeat(64), expectedHostCount: 0,
  };
  const current = {
    component: 'bot', serviceKey: 'bot', platform: 'win32', architecture: 'x64',
    serviceGeneration: 2, manifestFingerprint: '4'.repeat(64), resourceProof: '6'.repeat(64),
    applicationManifestFingerprint: '8'.repeat(64), shawlManifestFingerprint: '9'.repeat(64),
    roles: windowsRoles, rolesFingerprint: serviceRolesFingerprint(windowsRoles, 'win32'),
    configuration,
    configurationFingerprint: serviceConfigurationFingerprint(configuration, { component: 'bot', platform: 'win32' }),
  };
  const application = {
    manifestFingerprint: '5'.repeat(64), releaseSequence: 1,
    archive: { sha256: 'a'.repeat(64) },
    entrypoints: { bot: 'bot/src/bot.js' },
    inventory: { treeFingerprint: 'b'.repeat(64) },
    compatibilityFingerprint: 'c'.repeat(64),
  };
  const shawl = windowsShawlManifest({ manifestFingerprint: 'e'.repeat(64) });
  const applicationPublication = windowsApplicationPublication(application);
  const shawlPublication = windowsShawlPublication(shawl);
  const shawlBinding = shawlPublication.binding;
  const publications = {
    application: applicationPublication,
    shawl: shawlPublication,
  };
  const absent = () => ({ present: false, value: null });
  const session = {
    platform: 'win32', architecture: 'x64', component: 'bot', serviceKey: 'bot', writes: 0,
    readManifest: () => ({ present: true, value: current }),
    readResourceProof: () => ({ present: true, value: {
      resourceProof: current.resourceProof, platformResourceFingerprint: 'c'.repeat(64),
      rolesFingerprint: current.rolesFingerprint, configurationFingerprint: current.configurationFingerprint,
    } }),
    readReferences: () => ({ present: true, value: {
      previous: { serviceGeneration: 1, artifacts: [applicationPublication.binding, shawlBinding] },
    } }),
    readJournal: () => ({ entries: [], head: absent(), pending: null }),
    readManualCleanup: absent, readStartupProof: absent,
    readRetainedDeploymentEnvelope: ({ purpose }) => ({ manifest: purpose === 'application' ? application : shawl }),
    readPublicationReceipt: ({ slot, artifactKind }) => {
      assert.equal(slot, 'previous');
      return publications[artifactKind];
    },
    assertApplicationRollback: ({ manifest, publication }) => {
      assert.equal(manifest, application);
      assert.equal(publication, publications.application);
      calls.push('application-verified');
    },
    assertShawlRollback: ({ manifest, publication }) => {
      assert.equal(manifest, shawl);
      assert.equal(publication, publications.shawl);
      calls.push('shawl-verified');
    },
    verifyInstalledNativeControl: ({ slot }) => { calls.push(`native-verified:${slot}`); },
    acceptProvisionalMetadata: () => assert.fail('fixture stops before metadata writes'),
    publishCurrentMetadata: () => assert.fail('fixture stops before metadata writes'),
    close: () => calls.push('close'),
  };
  const lifecycle = createServiceLifecycle({
    platform: 'win32', architecture: 'x64', native: {}, store: { openMutation: () => session },
    serviceController: { probe: () => assert.fail('fixture stops before the service controller') },
    observeApplication: () => assert.fail('fixture stops before startup'),
    planResource: ({ release }) => {
      assert.equal(release.shawlManifest, shawl);
      assert.equal(release.entrypointPath, windowsLocationPath(application));
      assert.equal(release.entrypointSha256, applicationPublication.locations[0].fileSha256);
      assert.equal(release.supervisorPath, shawlPublication.locations[0].absolutePath);
      assert.equal(release.supervisorSha256, shawl.executable.sha256);
      assert.equal(release.publicationReceipts.application.publication, applicationPublication);
      assert.equal(release.publicationReceipts.application.location, applicationPublication.locations[0]);
      assert.equal(release.publicationReceipts.shawl.publication, shawlPublication);
      assert.equal(release.publicationReceipts.shawl.location, shawlPublication.locations[0]);
      calls.push('plan');
      throw stoppedAtPlanner;
    },
  });
  await assert.rejects(lifecycle.rollback({
    schemaVersion: 1, target: { component: 'bot' }, roles: windowsRoles,
    expected: {
      serviceGeneration: 2, resourceProof: current.resourceProof,
      currentManifestFingerprint: current.manifestFingerprint,
      predecessorManifestFingerprint: application.manifestFingerprint,
    },
    acceptServiceDisruption: true,
  }), (error) => error.name === 'ServiceLifecycleError' && error.cause === stoppedAtPlanner);
  assert.deepEqual(calls, ['application-verified', 'shawl-verified', 'native-verified:current', 'native-verified:previous', 'plan', 'close']);
  assert.equal(session.writes, 0);
});

function windowsShawlIntent(manifest) {
  const relativePath = manifest.executable.name;
  const fields = {
    schemaVersion: 1,
    rootKind: 'shawl',
    artifactFingerprint: manifest.executable.sha256,
    relativePath,
    absoluteRoot: 'C:\\gjc-remote\\supervisors\\shawl',
    absolutePath: `C:\\gjc-remote\\supervisors\\shawl\\${manifest.executable.sha256}\\${relativePath}`,
    anchorIdentityFingerprint: 'd'.repeat(64),
    missingSegments: [manifest.executable.sha256, relativePath],
    existingDirectoryIdentity: null,
    writes: 0,
  };
  return Object.freeze({ ...fields, intentFingerprint: canonicalJsonHash(fields) });
}

function windowsCandidateFixture(signedEntrypoint, store = null, acquisitionOverride = null) {
  const calls = [];
  const stoppedAtPlanner = new Error('stopped at planner');
  const manifest = windowsApplicationManifest({
    manifestFingerprint: '2'.repeat(64),
    archiveSha256: '3'.repeat(64),
  });
  const shawl = windowsShawlManifest({ manifestFingerprint: '4'.repeat(64) });
  const intents = { application: windowsLocationIntent(manifest), shawl: windowsShawlIntent(shawl) };
  const absent = () => ({ present: false, value: null });
  const floor = () => ({ floor: { committedSequence: 0, highestReservedSequence: 0, highestReservedManifestFingerprint: null } });
  const session = {
    platform: 'win32', architecture: 'x64', component: 'bot', serviceKey: 'bot', writes: 0,
    readManifest: absent,
    readResourceProof: absent,
    readReferences: absent,
    readManualCleanup: absent,
    readStartupProof: absent,
    readSiblingReferences: () => [],
    readJournal: () => ({ entries: [], head: absent(), pending: null }),
    assertFloorCas: () => ({ application: floor(), shawl: floor() }),
    readApplicationFloor: floor,
    readShawlFloor: floor,
    planArtifactLocation(input) {
      assert.equal(this.writes, 0);
      const expected = input.purpose === 'application'
        ? [manifest, manifest.entrypoints.bot]
        : [shawl, shawl.executable.name];
      assert.equal(input.manifest, expected[0]);
      assert.equal(input.relativePath, expected[1]);
      calls.push(`plan-location:${input.purpose}`);
      return intents[input.purpose];
    },
    acceptProvisionalMetadata: () => assert.fail('fixture stops before metadata writes'),
    publishCurrentMetadata: () => assert.fail('fixture stops before metadata writes'),
    close: () => calls.push('session-close'),
  };
  const acquisition = {
    readManifests: () => Object.freeze({ application: manifest, shawl, signedEntrypoint }),
    reserve: () => assert.fail('must not reserve before the prepared transaction'),
    publish: () => assert.fail('must not publish before the prepared transaction'),
    close: () => calls.push('acquisition-close'),
  };
  const lifecycle = createServiceLifecycle({
    platform: 'win32', architecture: 'x64', native: {},
    store: store ?? { openMutation: () => session }, acquisition: acquisitionOverride ?? acquisition,
    compatibility: () => assert.fail('must not continue past planning'),
    observeApplication: () => assert.fail('must not start'),
    serviceController: () => assert.fail('must not construct a service controller before planning'),
    planResource: ({ release }) => {
      assert.equal(session.writes, 0);
      assert.equal(release.shawlManifest, shawl);
      assert.equal(release.entrypointPath, intents.application.absolutePath);
      assert.equal(release.entrypointSha256, signedEntrypoint.sha256);
      assert.equal(release.supervisorPath, intents.shawl.absolutePath);
      assert.equal(release.supervisorSha256, shawl.executable.sha256);
      calls.push('plan');
      throw stoppedAtPlanner;
    },
  });
  const request = {
    schemaVersion: 1,
    target: { component: 'bot' },
    roles: windowsRoles,
    configuration: {
      runtimePath: 'C:/runtime', workingDirectory: 'C:/work', homeDirectory: 'C:/home',
      logDirectory: 'C:/log', channelsConfig: 'C:/channels',
      expectedHostSetFingerprint: '7'.repeat(64), expectedHostCount: 0,
    },
    source: {
      kind: 'offline', applicationManifestPath: 'C:/m',
      applicationSignaturePath: 'C:/s', applicationArchivePath: 'C:/a',
      shawlManifestPath: 'C:/sm', shawlSignaturePath: 'C:/ss',
      shawlExecutablePath: 'C:/sa',
    },
    expected: { serviceGeneration: 0, resourceProof: null, applicationSequenceFloor: 0, shawlSequenceFloor: 0 },
  };
  return { calls, session, lifecycle, request, stoppedAtPlanner, acquisition };
}

test('Windows candidate launch plans the signed entrypoint digest over write-free intents', async () => {
  const fixture = windowsCandidateFixture(Object.freeze({ path: 'bot/src/bot.js', sha256: '6'.repeat(64), size: 42 }));
  await assert.rejects(fixture.lifecycle.install(fixture.request), (error) => error.name === 'ServiceLifecycleError' && error.cause === fixture.stoppedAtPlanner);
  assert.deepEqual(fixture.calls, ['plan-location:application', 'plan-location:shawl', 'plan', 'acquisition-close', 'session-close']);
  assert.equal(fixture.session.writes, 0);
});

// The acquisition double supplies authenticated existing-publication evidence.
// This models a second component sharing an already retained bot archive, and
// stops at the first resource-publication edge without executing a service.
function linuxExistingPublicationFixture(firstInstallChecks, fresh = false) {
  const calls = [];
  const entries = [];
  const locationPlans = [];
  const manualRecords = [];
  const absent = () => ({ present: false, value: null });
  const target = { component: 'daemon', hostId: 'same-archive-host' };
  const serviceKey = serviceKeyForTarget(target);
  const configuration = {
    runtimePath: '/runtime', workingDirectory: '/work', homeDirectory: '/home', logDirectory: '/log',
  };
  const application = Object.freeze({
    ...linuxApplicationManifest(),
    entrypoints: Object.freeze({ bot: 'bot/src/bot.js', daemon: 'daemon/src/daemon.js' }),
    nativeControl: Object.freeze({ manifestPath: 'native-control/build/Release/native-control.manifest.json' }),
  });
  const botPublication = linuxApplicationPublication(application, { fileSha256: '8'.repeat(64) });
  const daemonPublication = linuxApplicationPublication(application, {
    component: 'daemon', parentInode: '20', fileInode: '21', fileSha256: '9'.repeat(64),
  });
  const binding = botPublication.binding;
  const daemonLocation = Object.freeze({ ...daemonPublication.locations[0], binding });
  const nativeLocation = Object.freeze({
    ...daemonLocation, publishedPath: application.nativeControl.manifestPath,
    absolutePath: `/opt/gjc-remote/releases/${application.archive.sha256}/${application.nativeControl.manifestPath}`,
    directoryIdentity: Object.freeze({ ...daemonLocation.directoryIdentity, inode: '30' }),
    fileIdentity: Object.freeze({ ...daemonLocation.fileIdentity, inode: '31' }),
    fileSha256: '6'.repeat(64),
  });
  const applicationPublication = Object.freeze({ binding, locations: Object.freeze([daemonLocation, nativeLocation]) });
  const finalPublication = linuxPublicationWithBinding(applicationPublication);
  const botReferences = buildServiceReferenceRecord({
    component: 'bot', serviceKey: 'bot', platform: 'linux', architecture: 'x64', serviceGeneration: 1,
    current: buildServiceReferenceSlot({
      serviceGeneration: 1, transactionId: 'tx-same-archive-bot', transactionNonce: '2'.repeat(32), artifacts: [binding],
    }, { platform: 'linux', component: 'bot' }),
    previous: null, provisional: null,
  });
  const signedEntrypoint = Object.freeze({ path: application.entrypoints.daemon, sha256: daemonLocation.fileSha256, size: 42 });
  const boundary = Object.assign(new Error('fixture stops before publishing the daemon resource'), {
    code: 'SERVICE_PUBLICATION_BOUNDARY_TEST_STOP',
  });
  const session = {
    platform: 'linux', architecture: 'x64', component: 'daemon', serviceKey, writes: 0,
    readManifest: absent, readResourceProof: absent, readReferences: absent,
    readManualCleanup: absent, readStartupProof: absent,
    readSiblingReferences: () => [], // The store does not forward bot references as systemd siblings.
    readJournal: () => ({ entries, head: entries.length ? { present: true, value: entries.at(-1) } : absent(), pending: null }),
    handoffServiceControllerLocks: () => Object.freeze({ kind: 'fixture-service-controller-locks' }),
    assertFloorCas(input) {
      assert.deepEqual(input, { applicationSequenceFloor: application.releaseSequence });
      return { application: { floor: { committedSequence: application.releaseSequence } } };
    },
    readApplicationFloor: () => ({ floor: { committedSequence: application.releaseSequence } }),
    planArtifactLocation(input) { locationPlans.push(input); assert.fail('existing publication must not enter missing-path planning'); },
    appendJournal(value) {
      validateServiceTransaction(value);
      assert.equal(value.previousJournalFingerprint, entries.at(-1)?.transactionFingerprint ?? null);
      entries.push(value);
      this.writes += 1;
      calls.push(value.phase);
    },
    acceptProvisionalMetadata({ transaction, manifest, resource }) {
      assert.deepEqual(transaction, entries.at(-1));
      assert.equal(manifest.component, 'daemon');
      assert.equal(manifest.applicationManifestFingerprint, application.manifestFingerprint);
      assert.equal(resource.applicationManifestFingerprint, application.manifestFingerprint);
      this.writes += 1;
      calls.push('metadata');
    },
    publishCurrentMetadata: () => assert.fail('fixture stops before activation'),
    publishManualCleanup(value, expected) {
      assert.deepEqual(expected, absent());
      manualRecords.push(value);
      this.writes += 1;
      calls.push('manual-marker');
      return { present: true, value };
    },
    close: () => calls.push('session-close'),
  };
  const acquisition = {
    readManifests() {
      calls.push('read-manifests');
      validateServiceArtifactBinding(binding, 'linux');
      assert.equal(botReferences.current.artifacts[0], applicationPublication.binding);
      return Object.freeze({ application, shawl: null, signedEntrypoint, applicationPublication });
    },
    reserve({ transaction, currentApplicationSequence, currentShawlSequence }) {
      assert.equal(transaction.phase, 'prepared');
      assert.equal(currentApplicationSequence, application.releaseSequence);
      assert.equal(currentShawlSequence, null);
      session.writes += 2; // Model the retained envelope and sequence reservation writes.
      calls.push('reserve');
    },
    publish({ transaction }) {
      assert.equal(transaction.phase, 'sequence-reserved');
      assert.equal(transaction, entries.at(-1), 'publication must receive the retained journal object, not a reconstructed successor');
      assert.equal(transaction.previousJournalFingerprint, entries.at(-2).transactionFingerprint);
      session.writes += 1; // Model the sequence commit, not a second immutable-tree publication.
      calls.push('publish');
      return Object.freeze({ application: Object.freeze({ manifest: application, publication: finalPublication }), shawl: null });
    },
    close: () => calls.push('acquisition-close'),
  };
  const serviceController = {
    writes: 0,
    probeInitialInstall() {
      assert.equal(entries.length, 0);
      assert.equal(session.writes, 0);
      calls.push('initial-absence');
      return { platformPhase: 'absent' };
    },
    probe() { calls.push('probe'); return { platformPhase: 'absent' }; },
    publishSuppressedResource(input) {
      calls.push('publish-suppressed');
      assert.deepEqual(input, {
        phase: 'transition-marker-intent', expectedCurrentSha256: null, siblings: [],
        release: { entrypointPath: daemonLocation.absolutePath, applicationManifestFingerprint: application.manifestFingerprint },
      });
      throw boundary;
    },
    startTrial: () => assert.fail('fixture stops before publishing or starting a service'),
  };
  const storeCalls = [];
  const lifecycle = createServiceLifecycle({
    platform: 'linux', architecture: 'x64', native: {}, acquisition, firstInstallChecks,
    store: { openMutation() { storeCalls.push('open'); return session; }, bootstrap() { storeCalls.push('bootstrap'); } },
    serviceController: ({ release, publicationReceipts }) => {
      assert.equal(release.entrypointPath, daemonLocation.absolutePath);
      assert.equal(release.entrypointSha256, signedEntrypoint.sha256);
      assert.equal(publicationReceipts?.application?.publication, fresh ? undefined : applicationPublication);
      calls.push('service-controller');
      return serviceController;
    },
    compatibility: () => calls.push('compatibility'),
    observeApplication: () => assert.fail('fixture stops before startup'),
    planResource: ({ release }) => {
      assert.equal(release.entrypointPath, daemonLocation.absolutePath);
      assert.notEqual(release.entrypointPath, botPublication.locations[0].absolutePath);
      assert.equal(release.entrypointSha256, signedEntrypoint.sha256);
      assert.equal(release.publicationReceipts?.application?.publication, fresh ? undefined : applicationPublication);
      assert.equal(session.writes, 0);
      calls.push('plan');
      return {
        trial: { resourceFingerprint: 'd'.repeat(64), resourceDescriptor: { name: serviceKey, phase: 'trial' } },
        final: { resourceFingerprint: 'f'.repeat(64), resourceDescriptor: { name: serviceKey, phase: 'final' } },
      };
    },
  });
  const request = {
    schemaVersion: 1, target, roles, configuration,
    source: { kind: 'offline', applicationManifestPath: '/m', applicationSignaturePath: '/s', applicationArchivePath: '/a' },
    expected: { serviceGeneration: 0, resourceProof: null, applicationSequenceFloor: application.releaseSequence },
  };
  return { lifecycle, request, session, storeCalls, acquisition, serviceController, application, applicationPublication, finalPublication, botPublication, botReferences, calls, entries, locationPlans, manualRecords, boundary };
}

function linuxDaemonReferenceCommitFixture(firstInstallChecks, fresh = false) {
  const fixture = linuxExistingPublicationFixture(firstInstallChecks, fresh);
  const { session, serviceController, entries, application, calls } = fixture;
  const absent = () => ({ present: false, value: null });
  const present = (value) => ({ present: true, value });
  const trial = { resourceFingerprint: 'd'.repeat(64), resourceDescriptor: { name: session.serviceKey, phase: 'trial' } };
  const final = { resourceFingerprint: 'f'.repeat(64), resourceDescriptor: { name: session.serviceKey, phase: 'final' } };
  let references = absent();
  let manifest = absent();
  let resource = absent();
  let provisional;
  let templateFingerprint = '7'.repeat(64);
  const referenceWrites = [];
  const append = (phase) => session.appendJournal(buildServiceTransaction({
    ...entries.at(-1), phase, substep: 'observed', previousJournalFingerprint: entries.at(-1).transactionFingerprint,
  }));
  session.readReferences = () => references;
  session.readManifest = () => manifest;
  session.readResourceProof = () => resource;
  session.createSharedTemplateBinding = (...args) => {
    assert.equal(args.length, 0);
    calls.push('capture-template');
    return Object.freeze(buildServiceArtifactBinding({
      artifactKind: 'shared-template', rootKind: null, artifactFingerprint: templateFingerprint,
      manifestFingerprint: null, treeFingerprint: null, directoryIdentity: null, directoryIdentityFingerprint: null,
    }, 'linux'));
  };
  session.publishReferences = function (value, expected) {
    validateServiceReferenceRecord(value);
    assert.equal(expected, references);
    const slot = value.provisional ?? value.current;
    assert.deepEqual(slot.artifacts.map((artifact) => artifact.artifactKind), ['application', 'shared-template']);
    assert.equal(slot.artifacts[0].manifestFingerprint, application.manifestFingerprint);
    assert.equal(slot.transactionId, entries[0].transactionId);
    assert.equal(slot.transactionNonce, entries[0].transactionNonce);
    if (value.provisional !== null) {
      assert.equal(entries.at(-1).phase, 'resource-published');
      assert.equal(value.serviceGeneration, 0);
      assert.equal(value.current, null);
      provisional = value.provisional;
    } else {
      assert.equal(entries.at(-1).phase, 'activation-observed');
      if (canonicalJson(value.current) !== canonicalJson(provisional)) {
        throw lifecycleStoreError('SERVICE_SCOPE_MISMATCH', 'publish_references', this.writes);
      }
    }
    references = present(value);
    referenceWrites.push(value);
    this.writes += 1;
    return references;
  };
  session.publishCurrentMetadata = function (input) {
    assert.equal(entries.at(-1).phase, 'activation-observed');
    assert.equal(input.expectedManifest, manifest);
    assert.equal(input.expectedResource, resource);
    calls.push('current-metadata');
    manifest = present(input.manifest);
    resource = present(input.resource);
    this.writes += 1;
  };
  serviceController.publishSuppressedResource = function () {
    assert.equal(references.present, false);
    this.writes += 1;
    append('resource-published');
    return trial;
  };
  serviceController.startTrial = function () {
    assert.equal(references.present, true);
    assert.equal(references.value.current, null);
    assert.ok(references.value.provisional);
    calls.push('start-trial');
    append('trial-start-observed');
    return trial;
  };
  serviceController.runStartupGate = () => append('startup-observed');
  serviceController.armFinalRestart = () => append('activation-observed');
  serviceController.enableFinal = () => { calls.push('enable-final'); return final; };
  return { ...fixture, referenceWrites, replaceTemplate() { templateFingerprint = '8'.repeat(64); } };
}

for (const evidenceProfile of ['linux-package-v2', 'linux-package-v4', '']) {
  test(`Linux rejects ${JSON.stringify(evidenceProfile)} before opening package mutation`, async () => {
    const fixture = linuxExistingPublicationFixture({ evidenceProfile, revalidateCompatibility: () => true });
    fixture.request.expected.applicationSequenceFloor = 0;
    await assert.rejects(fixture.lifecycle.install(fixture.request), {
      code: 'SERVICE_INVALID', operation: 'recheck_install_compatibility', writes: 0,
    });
    assert.deepEqual(fixture.storeCalls, []);
  });
}

test('Linux package installation requires zero floor and refuses preexisting publications', async () => {
  const fixture = linuxExistingPublicationFixture({
    evidenceProfile: 'linux-package-v3', checkpoint() {}, revalidateCompatibility: () => true,
  });
  await assert.rejects(fixture.lifecycle.install(fixture.request), { code: 'SERVICE_INVALID', writes: 0 });
  assert.deepEqual(fixture.storeCalls, []);
  fixture.request.expected.applicationSequenceFloor = 0;
  fixture.session.assertFloorCas = () => ({ application: { floor: { committedSequence: 0 } } });
  await assert.rejects(fixture.lifecycle.install(fixture.request), { code: 'SERVICE_STALE', writes: 0 });
  assert.deepEqual(fixture.entries, []);
});

for (const variant of ['valid', 'spliced-intent', 'wrong-archive', 'stock-binding']) {
  test(`Linux daemon package settlement: ${variant}`, async () => {
    const fixture = linuxDaemonReferenceCommitFixture({
      evidenceProfile: 'linux-package-v3', checkpoint() {}, afterPublication() {},
      armWitness() {}, revalidateWitness() {}, revalidateCompatibility: () => true,
    }, true);
    const { request, application, acquisition, session, entries, finalPublication } = fixture;
    request.expected.applicationSequenceFloor = 0;
    session.readApplicationFloor = () => ({ floor: { committedSequence: 0 } });
    session.assertFloorCas = () => ({ application: session.readApplicationFloor() });
    session.planArtifactLocation = () => linuxLocationIntent(application, 'daemon');
    acquisition.readManifests = () => ({
      application, shawl: null,
      signedEntrypoint: Object.freeze({
        path: application.entrypoints.daemon, sha256: finalPublication.locations[0].fileSha256, size: 42,
      }),
    });
    acquisition.reserve = ({ transaction, currentApplicationSequence }) => {
      assert.equal(currentApplicationSequence, 0);
      assert.equal(transaction.phase, 'prepared');
      assert.equal(transaction.schemaVersion, 3);
      assert.equal(transaction.evidenceProfile, 'linux-package-v3');
      assert.equal(transaction.publicationEvidence, null);
    };
    acquisition.publish = ({ transaction }) => {
      assert.equal(transaction.phase, 'sequence-reserved');
      const sourceIdentity = finalPublication.binding.directoryIdentity;
      const publicationEvidence = {
        scratchIdentity: { ...sourceIdentity, profile: 'service-staging-directory', mode: 0o40700, inode: '41' },
        sourceIdentity, destinationRootIdentity: { ...sourceIdentity, inode: '42' },
        archiveSha256: variant === 'wrong-archive' ? '3'.repeat(64) : application.archive.sha256,
        layoutSha256: '4'.repeat(64), floorFingerprint: '5'.repeat(64), expectedAbsent: true,
      };
      session.appendJournal(buildServiceTransaction({
        ...transaction, phase: 'publication-intent', substep: 'intent',
        previousJournalFingerprint: transaction.transactionFingerprint, publicationEvidence,
      }));
      const observed = buildServiceTransaction({
        ...transaction, phase: 'publication-observed', substep: 'observed',
        previousJournalFingerprint: entries.at(-1).transactionFingerprint,
        publicationEvidence: variant === 'spliced-intent'
          ? { ...publicationEvidence, floorFingerprint: '6'.repeat(64) } : publicationEvidence,
      });
      session.appendJournal(observed);
      const binding = variant === 'stock-binding' ? finalPublication.binding : buildServiceArtifactBinding({
        ...finalPublication.binding, schemaVersion: 3, evidenceProfile: 'linux-package-v3',
        layoutSha256: publicationEvidence.layoutSha256, settlementFingerprint: observed.transactionFingerprint,
      }, 'linux');
      return { application: { manifest: application, publication: linuxPublicationWithBinding(finalPublication, binding) } };
    };
    const result = fixture.lifecycle.install(request);
    if (variant !== 'valid') {
      await assert.rejects(result, { code: 'SERVICE_MANUAL_CLEANUP' });
      assert.equal(entries.at(-1).phase, 'publication-observed');
      assert.deepEqual(fixture.referenceWrites, []);
      return;
    }
    await result;
    assert.equal(entries.at(-1).phase, 'committed');
    for (const entry of entries) {
      assert.equal(entry.schemaVersion, 3);
      assert.equal(entry.evidenceProfile, 'linux-package-v3');
      if (!entry.phase.startsWith('publication-')) assert.equal(entry.publicationEvidence, null);
    }
    assert.deepEqual(fixture.referenceWrites[0].provisional, fixture.referenceWrites[1].current);
    assert.deepEqual(fixture.referenceWrites[1].current.artifacts.map((artifact) => artifact.schemaVersion), [3, 1]);
  });
}

test('Linux first daemon install records application/template provisional refs before trial and promotes the identical slot', async () => {
  const fixture = linuxDaemonReferenceCommitFixture();
  const result = await fixture.lifecycle.install(fixture.request);
  assert.equal(result.serviceGeneration, 1);
  assert.equal(fixture.entries.at(-1).phase, 'committed');
  assert.ok(fixture.entries.every((entry) => entry.schemaVersion === 1 && !Object.hasOwn(entry, 'evidenceProfile')));
  assert.equal(fixture.referenceWrites.length, 2);
  assert.deepEqual(fixture.referenceWrites[1].current, fixture.referenceWrites[0].provisional);
  assert.equal(fixture.referenceWrites[1].provisional, null);
  assert.deepEqual(fixture.referenceWrites[1].current.artifacts.map((artifact) => artifact.artifactKind), ['application', 'shared-template']);
  assert.equal(fixture.session.readManifest().value.resourceProof, fixture.session.readResourceProof().value.resourceProof);
  assert.equal(fixture.calls.filter((value) => value === 'capture-template').length, 2);
  assert.ok(fixture.calls.indexOf('capture-template') < fixture.calls.indexOf('start-trial'));
  const malformed = structuredClone(fixture.referenceWrites[1]);
  malformed.current.artifacts.reverse();
  delete malformed.current.slotFingerprint;
  malformed.current.slotFingerprint = canonicalJsonHash(malformed.current);
  delete malformed.referenceRecordFingerprint;
  malformed.referenceRecordFingerprint = canonicalJsonHash(malformed);
  assert.throws(() => validateServiceReferenceRecord(malformed), /service reference artifact order/);
});

test('a foreign unit is refused before host-state preparation or a prepared journal write', async () => {
  const fixture = linuxDaemonReferenceCommitFixture({ checkpoint() {}, revalidateCompatibility: () => assert.fail('foreign unit') });
  fixture.serviceController.probeInitialInstall = () => ({ platformPhase: 'foreign' });
  await assert.rejects(fixture.lifecycle.install(fixture.request), { code:'SERVICE_STALE', writes:0 });
  assert.equal(fixture.calls.includes('compatibility'), false);
  assert.equal(fixture.entries.length, 0);
  assert.deepEqual(fixture.referenceWrites, []);
});

test('Linux first install requires the final SDK check before any mutation', async () => {
  const fixture = linuxDaemonReferenceCommitFixture({ checkpoint() {} });
  await assert.rejects(fixture.lifecycle.install(fixture.request), {
    code: 'SERVICE_INVALID', operation: 'recheck_install_compatibility', writes: 0,
  });
  assert.deepEqual(fixture.storeCalls, []);
  assert.deepEqual(fixture.entries, []);
  assert.equal(fixture.session.writes + fixture.serviceController.writes, 0);
});

for (const outcome of ['verified', 'drift', 'false', 'missing-result']) {
  test(`Linux first install checks the SDK alone after enablement and before metadata: ${outcome}`, async () => {
    const fixture = linuxDaemonReferenceCommitFixture({
      checkpoint() {},
      afterPublication: () => fixture.calls.push('published-check'),
      armWitness: () => fixture.calls.push('arm-witness'),
      revalidateWitness: (_, phase) => fixture.calls.push(`witness:${phase}`),
      async revalidateCompatibility(...args) {
        assert.deepEqual(args, []);
        await Promise.resolve();
        fixture.calls.push('sdk-check');
        if (outcome === 'drift') throw lifecycleStoreError('SERVICE_COMPATIBILITY_SDK_DRIFT', 'observe_service_compatibility');
        if (outcome === 'verified') return true;
        if (outcome === 'false') return false;
      },
    });
    const pending = fixture.lifecycle.install(fixture.request);
    if (outcome === 'verified') {
      await pending;
      assert.equal(fixture.entries.at(-1).phase, 'committed');
    } else {
      const expectedCode = outcome === 'drift' ? 'SERVICE_COMPATIBILITY_SDK_DRIFT' : 'SERVICE_STALE';
      await assert.rejects(pending, error => error.code === expectedCode &&
        error.writes > 0 && error.writes === fixture.session.writes + fixture.serviceController.writes);
      assert.equal(fixture.session.readManifest().present, false);
      assert.equal(fixture.session.readResourceProof().present, false);
      assert.equal(fixture.referenceWrites.length, 1);
      assert.ok(fixture.session.readReferences().value.provisional);
      assert.equal(fixture.entries.at(-1).phase, 'activation-observed');
      assert.equal(fixture.manualRecords.length, 1);
    }
    assert.deepEqual(fixture.calls.filter(call => call.startsWith('witness:') ||
      ['published-check', 'arm-witness', 'enable-final', 'sdk-check', 'current-metadata'].includes(call)), [
      'published-check', 'arm-witness', 'witness:trial', 'witness:final-restart-armed', 'enable-final', 'sdk-check',
      ...(outcome === 'verified' ? ['current-metadata'] : []),
    ]);
  });
}

for (const boundary of ['afterPublication', 'armWitness', 'trial', 'final-restart-armed', 'sdk-check']) {
  test(`cancellation during ${boundary} cannot admit the next first-install action`, async () => {
    let stopped = false;
    const edges = [];
    const pauseAt = async phase => { edges.push(phase); await Promise.resolve(); stopped = phase === boundary; };
    const fixture = linuxDaemonReferenceCommitFixture({
      checkpoint() { if (stopped) throw lifecycleStoreError('SERVICE_ABORTED','check_first_install'); },
      afterPublication: () => pauseAt('afterPublication'),
      armWitness: () => pauseAt('armWitness'),
      revalidateWitness: (_, phase) => pauseAt(phase),
      async revalidateCompatibility() { await pauseAt('sdk-check'); return true; },
    });
    let enabled = false;
    const enable = fixture.serviceController.enableFinal;
    fixture.serviceController.enableFinal = () => { enabled = true; return enable(); };
    await assert.rejects(fixture.lifecycle.install(fixture.request), error =>
      error.code === 'SERVICE_ABORTED' && error.writes === fixture.session.writes + fixture.serviceController.writes);
    assert.ok(edges.includes(boundary));
    assert.equal(enabled, boundary === 'sdk-check');
    assert.equal(fixture.session.readManifest().present, false);
    assert.equal(fixture.entries.some(x => x.phase === 'committed'),false);
    if (boundary === 'afterPublication') assert.equal(fixture.serviceController.writes,0);
    if (boundary === 'armWitness') assert.equal(fixture.calls.includes('start-trial'),false);
    if (boundary === 'trial') assert.equal(fixture.entries.some(x => x.phase === 'activation-observed'),false);
  });
}

for (const failure of ['after-provisional', 'replaced-template']) {
  test(`Linux daemon reference composition ${failure} cannot commit or discard provisional writes`, async () => {
    const fixture = linuxDaemonReferenceCommitFixture();
    if (failure === 'after-provisional') {
      fixture.serviceController.startTrial = () => {
        assert.ok(fixture.session.readReferences().value.provisional);
        throw lifecycleStoreError('SERVICE_PENDING', 'start_trial', fixture.session.writes);
      };
    } else {
      const arm = fixture.serviceController.armFinalRestart;
      fixture.serviceController.armFinalRestart = () => { arm(); fixture.replaceTemplate(); };
    }
    await assert.rejects(fixture.lifecycle.install(fixture.request), (error) => {
      assert.equal(error.code, failure === 'after-provisional' ? 'SERVICE_PENDING' : 'SERVICE_SCOPE_MISMATCH');
      assert.equal(error.writes, fixture.session.writes + fixture.serviceController.writes);
      assert.ok(error.writes > 0);
      return true;
    });
    assert.equal(fixture.entries.some((entry) => entry.phase === 'committed'), false);
    assert.equal(fixture.referenceWrites.length, 1);
    assert.equal(fixture.session.readReferences().value.current, null);
    assert.deepEqual(fixture.session.readReferences().value.provisional, fixture.referenceWrites[0].provisional);
    assert.equal(fixture.manualRecords.length, failure === 'after-provisional' ? 0 : 1);
  });
}

for (const variant of ['unretained-identity', 'wrong-head', 'wrong-predecessor', 'malformed-transaction']) {
  test(`Linux acquisition publication refuses ${variant} journal handoff before further effects`, async () => {
    const fixture = linuxExistingPublicationFixture();
    const readJournal = fixture.session.readJournal;
    fixture.session.readJournal = () => {
      const journal = readJournal();
      const tail = journal.entries.at(-1);
      if (tail?.phase !== 'sequence-reserved') return journal;
      const altered = variant === 'unretained-identity'
        ? buildServiceTransaction({ ...tail, transactionId: 'other-install' })
        : variant === 'wrong-predecessor' ? buildServiceTransaction({ ...tail, previousJournalFingerprint: '0'.repeat(64) })
        : variant === 'malformed-transaction' ? { ...tail, transactionFingerprint: '0'.repeat(64) } : tail;
      return { ...journal, entries: [...journal.entries.slice(0, -1), altered],
        head: { present: true, value: { ...altered, transactionFingerprint: variant === 'wrong-head' ? '0'.repeat(64) : altered.transactionFingerprint } } };
    };
    await assert.rejects(fixture.lifecycle.install(fixture.request), (error) => error.code === 'SERVICE_PENDING' && error.writes === fixture.session.writes);
    assert.equal(fixture.calls.includes('publish'), false);
    assert.equal(fixture.calls.includes('publish-suppressed'), false);
    assert.equal(fixture.manualRecords.length, 0);
    assert.equal(fixture.entries.at(-1).phase, 'sequence-reserved');
    assert.ok(fixture.session.writes > 0);
  });
}

test('Linux second-component same-archive reuse admits the verified daemon location without missing-path planning', async () => {
  const fixture = linuxExistingPublicationFixture();
  const referenceFingerprint = canonicalJsonHash(fixture.botReferences);
  assert.notEqual(fixture.finalPublication, fixture.applicationPublication);
  assert.deepEqual(fixture.finalPublication, fixture.applicationPublication);
  await assert.rejects(fixture.lifecycle.install(fixture.request), (error) =>
    error.code === fixture.boundary.code && error.cause === fixture.boundary && error.writes === 8);
  assert.deepEqual(fixture.locationPlans, []);
  assert.deepEqual(fixture.manualRecords, []);
  assert.equal(fixture.session.writes, 8);
  assert.equal(fixture.serviceController.writes, 0);
  assert.equal(canonicalJsonHash(fixture.botReferences), referenceFingerprint);
  assert.deepEqual(fixture.entries.map((entry) => entry.phase), [
    'prepared', 'sequence-reserved', 'release-published', 'transition-marker-intent',
  ]);
  assert.deepEqual(fixture.calls, [
    'read-manifests', 'plan', 'compatibility', 'service-controller', 'initial-absence', 'prepared', 'metadata',
    'reserve', 'sequence-reserved', 'publish', 'release-published', 'transition-marker-intent',
    'publish-suppressed', 'acquisition-close', 'session-close',
  ]);
});

function changedLinuxExistingPublication(fixture, variant) {
  const publication = fixture.applicationPublication;
  let binding = publication.binding;
  let location = publication.locations[0];
  if (variant === 'bindingFingerprint') {
    binding = { ...binding, bindingFingerprint: '0'.repeat(64) };
    assert.equal(binding.directoryIdentityFingerprint, canonicalJsonHash(binding.directoryIdentity));
    assert.notEqual(binding.bindingFingerprint, serviceArtifactBindingFingerprint(binding));
    assert.throws(() => validateServiceArtifactBinding(binding, 'linux'), /service artifact binding fingerprint/);
  } else if (variant === 'directoryIdentityFingerprint') {
    binding = { ...binding, directoryIdentityFingerprint: '0'.repeat(64) };
    binding.bindingFingerprint = serviceArtifactBindingFingerprint(binding);
    assert.notEqual(binding.directoryIdentityFingerprint, canonicalJsonHash(binding.directoryIdentity));
    assert.throws(() => validateServiceArtifactBinding(binding, 'linux'), /artifact directory identity fingerprint/);
  } else if (variant === 'signed digest') {
    location = { ...location, fileSha256: '0'.repeat(64) };
  } else if (variant === 'file owner') {
    location = { ...location, fileIdentity: { ...location.fileIdentity, owner: roles.management.value } };
  } else if (variant === 'parent owner') {
    location = { ...location, directoryIdentity: { ...location.directoryIdentity, owner: roles.management.value } };
  } else if (variant === 'file identity') {
    location = { ...location, fileIdentity: { ...location.fileIdentity, inode: '41' } };
  } else if (variant === 'parent identity') {
    location = { ...location, directoryIdentity: { ...location.directoryIdentity, inode: '40' } };
  } else if (variant === 'release root identity') {
    const directoryIdentity = { ...binding.directoryIdentity, inode: '4' };
    binding = buildServiceArtifactBinding({
      ...binding, directoryIdentity, directoryIdentityFingerprint: canonicalJsonHash(directoryIdentity),
    }, 'linux');
  } else if (variant === 'other component') {
    location = fixture.botPublication.locations[0];
  } else assert.fail(`unknown publication fault: ${variant}`);
  if (variant !== 'bindingFingerprint' && variant !== 'directoryIdentityFingerprint') {
    validateServiceArtifactBinding(binding, 'linux');
  }
  if (variant === 'file identity' || variant === 'parent identity' || variant === 'release root identity') {
    assert.equal(location.fileSha256, publication.locations[0].fileSha256, 'replacement identities keep byte-identical signed content');
  }
  return linuxPublicationWithBinding({
    binding, locations: [location, ...publication.locations.slice(1)],
  });
}

for (const variant of ['bindingFingerprint', 'directoryIdentityFingerprint', 'signed digest', 'other component', 'file owner', 'parent owner']) {
  test(`Linux existing publication rejects ${variant} before planning without an absence fallback`, async () => {
    const fixture = linuxExistingPublicationFixture();
    const changed = changedLinuxExistingPublication(fixture, variant);
    const readManifests = fixture.acquisition.readManifests;
    fixture.acquisition.readManifests = () => Object.freeze({ ...readManifests(), applicationPublication: changed });
    await assert.rejects(fixture.lifecycle.install(fixture.request), {
      code: ['other component', 'file owner', 'parent owner'].includes(variant) ? 'SERVICE_PENDING' : 'SERVICE_SCOPE_MISMATCH', operation: 'install', writes: 0,
    });
    assert.deepEqual(fixture.locationPlans, []);
    assert.deepEqual(fixture.entries, []);
    assert.deepEqual(fixture.manualRecords, []);
    assert.equal(fixture.session.writes, 0);
    assert.equal(fixture.serviceController.writes, 0);
    assert.deepEqual(fixture.calls, ['read-manifests', 'acquisition-close', 'session-close']);
  });
}

for (const variant of [
  'bindingFingerprint', 'directoryIdentityFingerprint', 'signed digest',
  'file identity', 'parent identity', 'release root identity', 'other component', 'file owner', 'parent owner',
]) {
  test(`Linux existing publication rechecks final ${variant} before any resource publication or trial`, async () => {
    const fixture = linuxExistingPublicationFixture();
    const changed = changedLinuxExistingPublication(fixture, variant);
    const publish = fixture.acquisition.publish;
    fixture.acquisition.publish = (input) => {
      const result = publish(input);
      return Object.freeze({ ...result, application: Object.freeze({ ...result.application, publication: changed }) });
    };
    await assert.rejects(fixture.lifecycle.install(fixture.request), (error) => {
      assert.equal(error.code, 'SERVICE_MANUAL_CLEANUP');
      assert.equal(error.operation, 'install');
      assert.equal(error.writes, 7, 'the primary preserves the pre-marker cumulative count');
      if (variant === 'other component') assert.equal(error.cause?.code, 'SERVICE_PENDING');
      return true;
    });
    assert.deepEqual(fixture.locationPlans, []);
    assert.equal(fixture.session.writes, 8, 'the retained manual marker adds one separately counted write');
    assert.equal(fixture.serviceController.writes, 0);
    const cleanup = getServiceCleanupEvidenceInternal(fixture.lifecycle);
    assert.equal(cleanup.writes, 8);
    assert.equal(cleanup.hasPrimary, true);
    assert.equal(cleanup.cleanup, null);
    assert.deepEqual(fixture.entries.map((entry) => entry.phase), ['prepared', 'sequence-reserved', 'release-published']);
    assert.equal(fixture.manualRecords.length, 1);
    const latest = fixture.entries.at(-1);
    assert.deepEqual(fixture.manualRecords[0], buildServiceManualCleanup({
      component: 'daemon', serviceKey: latest.serviceKey, platform: 'linux', architecture: 'x64',
      serviceGeneration: latest.serviceGeneration, transactionId: latest.transactionId,
      journalFingerprint: latest.transactionFingerprint, phase: 'release-published',
      reason: 'platform-evidence-gap', operatorAction: 'repair-protected-control-store',
      expectedDisposition: 'absent', expectedOldProofFingerprint: latest.old.oldFingerprint,
      observedDisposition: 'torn', observedFingerprint: null, blockedUntilOperatorAction: true,
    }));
    assert.deepEqual(fixture.calls, [
      'read-manifests', 'plan', 'compatibility', 'service-controller', 'initial-absence', 'prepared', 'metadata',
      'reserve', 'sequence-reserved', 'publish', 'release-published', 'probe', 'manual-marker',
      'acquisition-close', 'session-close',
    ]);
  });
}

test('first install bootstraps only after an exact absent-store result', async () => {
  const storeCalls = [];
  let fixture;
  const store = {
    openMutation() {
      storeCalls.push('open-mutation');
      throw lifecycleStoreError('SERVICE_STORE_ABSENT', 'open_service_store');
    },
    bootstrap() {
      storeCalls.push('bootstrap');
      return fixture.session;
    },
  };
  fixture = windowsCandidateFixture(
    Object.freeze({ path: 'bot/src/bot.js', sha256: '6'.repeat(64), size: 42 }),
    store,
  );
  await assert.rejects(fixture.lifecycle.install(fixture.request), (error) => error.name === 'ServiceLifecycleError' && error.cause === fixture.stoppedAtPlanner);
  assert.deepEqual(storeCalls, ['open-mutation', 'bootstrap']);
  assert.deepEqual(fixture.calls, ['plan-location:application', 'plan-location:shawl', 'plan', 'acquisition-close', 'session-close']);
  assert.equal(fixture.session.writes, 0);
});

for (const at of ['open', 'bootstrap']) {
  test(`first install preserves ${at} cleanup uncertainty and never retries the pristine-store predicate`, async () => {
    const calls = [];
    const store = {
      openMutation() {
        calls.push('open');
        const error = lifecycleStoreError('SERVICE_STORE_ABSENT', 'open_service_store');
        if (at === 'open') recordServiceCleanupOutcomeInternal(store, true, error, [new Error('close failed')], null, 3);
        throw error;
      },
      bootstrap() {
        calls.push('bootstrap');
        const error = lifecycleStoreError('SERVICE_ALREADY_EXISTS', 'open_service_root');
        recordServiceCleanupOutcomeInternal(store, true, error, [new Error('close failed')], null, 3);
        throw error;
      },
    };
    const fixture = windowsCandidateFixture({ path: 'bot/src/bot.js', sha256: '6'.repeat(64), size: 42 }, store);
    const receipt = await runServiceCli({ argv:['install'], input:canonicalJsonBytes(fixture.request),
      platform:'win32',architecture:'x64',lifecycle:fixture.lifecycle });
    assert.equal(receipt.code, at === 'open' ? 'SERVICE_STORE_ABSENT' : 'SERVICE_ALREADY_EXISTS');
    assert.equal(receipt.ambiguous,true);
    assert.equal(receipt.writes,3);
    assert.deepEqual(calls, at === 'open' ? ['open'] : ['open','bootstrap']);
  });
}

test('immutable acquisition errors retain safe metadata and bootstrap writes without leaking diagnostics', async () => {
  class ImmutableServiceAcquisitionError extends Error {
    constructor() {
      super('private acquisition diagnostic');
      Object.defineProperties(this, {
        name: { value: 'ServiceAcquisitionError' },
        code: { value: 'SERVICE_ACCESS_DENIED', enumerable: true },
        operation: { value: 'read_service_acquisition_manifests', enumerable: true },
        writes: { value: 1, enumerable: true },
        ambiguous: { value: true, enumerable: true },
      });
    }
  }
  const acquisitionError = new ImmutableServiceAcquisitionError();
  const storeCalls = [];
  let fixture;
  const store = {
    openMutation() {
      storeCalls.push('open-mutation');
      throw lifecycleStoreError('SERVICE_STORE_ABSENT', 'open_service_store');
    },
    bootstrap() {
      storeCalls.push('bootstrap');
      fixture.session.writes = 3;
      return fixture.session;
    },
  };
  const acquisition = {
    readManifests() { throw acquisitionError; },
    reserve: () => assert.fail('must not reserve before the prepared transaction'),
    publish: () => assert.fail('must not publish before the prepared transaction'),
    close: () => fixture.calls.push('acquisition-close'),
  };
  fixture = windowsCandidateFixture(
    Object.freeze({ path: 'bot/src/bot.js', sha256: '6'.repeat(64), size: 42 }),
    store,
    acquisition,
  );

  await assert.rejects(fixture.lifecycle.install(fixture.request), (error) => {
    assert.notEqual(error, acquisitionError);
    assert.equal(error.name, 'ServiceLifecycleError');
    assert.equal(error.code, 'SERVICE_ACCESS_DENIED');
    assert.equal(error.operation, 'install');
    assert.equal(error.writes, 3);
    assert.equal(error.ambiguous, true);
    assert.deepEqual(Object.keys(error), ['name', 'code', 'operation', 'writes', 'ambiguous']);
    for (const key of ['code', 'operation', 'writes', 'ambiguous']) {
      const descriptor = Object.getOwnPropertyDescriptor(error, key);
      assert.equal(descriptor.enumerable, true);
      assert.equal(descriptor.get, undefined);
      assert.equal(descriptor.set, undefined);
    }
    assert.equal(error.cause, acquisitionError);
    assert.equal(Object.getOwnPropertyDescriptor(error, 'cause').enumerable, false);
    assert.equal(error.message, 'install failed');
    assert.doesNotMatch(error.message, /private acquisition diagnostic/);
    assert.doesNotMatch(error.stack, /private acquisition diagnostic/);
    return true;
  });

  assert.equal(acquisitionError.message, 'private acquisition diagnostic');
  assert.deepEqual(
    ['name', 'code', 'operation', 'writes', 'ambiguous'].map((key) => [
      key, acquisitionError[key], Object.getOwnPropertyDescriptor(acquisitionError, key).writable,
    ]),
    [
      ['name', 'ServiceAcquisitionError', false],
      ['code', 'SERVICE_ACCESS_DENIED', false],
      ['operation', 'read_service_acquisition_manifests', false],
      ['writes', 1, false],
      ['ambiguous', true, false],
    ],
  );
  assert.deepEqual(storeCalls, ['open-mutation', 'bootstrap']);
  assert.deepEqual(fixture.session.readJournal().entries, []);
  assert.equal(fixture.session.writes, 3);
  assert.deepEqual(fixture.calls, ['acquisition-close', 'session-close']);
});

test('stale floor CAS refuses an absent-store install before bootstrap', async () => {
  const storeCalls = [];
  let fixture;
  const store = {
    openMutation() {
      storeCalls.push('open-mutation');
      throw lifecycleStoreError('SERVICE_STORE_ABSENT', 'open_service_store');
    },
    bootstrap() {
      storeCalls.push('bootstrap');
      return fixture.session;
    },
  };
  fixture = windowsCandidateFixture(
    Object.freeze({ path: 'bot/src/bot.js', sha256: '6'.repeat(64), size: 42 }),
    store,
  );
  fixture.request.expected.applicationSequenceFloor = 1;
  await assert.rejects(fixture.lifecycle.install(fixture.request), (error) => error.code === 'SERVICE_STALE');
  assert.deepEqual(storeCalls, ['open-mutation']);
  assert.deepEqual(fixture.calls, []);
});

test('nonzero install generation or resource proof is rejected before opening or bootstrapping', async () => {
  const storeCalls = [];
  const fixture = windowsCandidateFixture(
    Object.freeze({ path: 'bot/src/bot.js', sha256: '6'.repeat(64), size: 42 }),
    {
      openMutation() { storeCalls.push('open-mutation'); },
      bootstrap() { storeCalls.push('bootstrap'); },
    },
  );
  for (const expected of [
    { ...fixture.request.expected, serviceGeneration: 1 },
    { ...fixture.request.expected, resourceProof: '1'.repeat(64) },
  ]) {
    fixture.request.expected = expected;
    await assert.rejects(fixture.lifecycle.install(fixture.request), (error) => error.code === 'SERVICE_INVALID');
  }
  assert.deepEqual(storeCalls, []);
  assert.deepEqual(fixture.calls, []);
});

test('only exact zero-write SERVICE_STORE_ABSENT evidence can enter bootstrap', async () => {
  for (const openError of [
    lifecycleStoreError('SERVICE_STORE_ABSENT', 'open_service_root'),
    lifecycleStoreError('SERVICE_STORE_ABSENT', 'open_service_store', 1),
    lifecycleStoreError('SERVICE_STORE_ABSENT', 'open_service_store', 0, true),
    lifecycleStoreError('SERVICE_ACCESS_DENIED', 'open_service_store'),
    new Error('unclassified open failure'),
  ]) {
    const storeCalls = [];
    const fixture = windowsCandidateFixture(
      Object.freeze({ path: 'bot/src/bot.js', sha256: '6'.repeat(64), size: 42 }),
      {
        openMutation() {
          storeCalls.push('open-mutation');
          throw openError;
        },
        bootstrap() { storeCalls.push('bootstrap'); },
      },
    );
    await assert.rejects(fixture.lifecycle.install(fixture.request), (error) => error === openError);
    assert.deepEqual(storeCalls, ['open-mutation']);
    assert.deepEqual(fixture.calls, []);
  }
});

test('non-install operations propagate store absence without bootstrapping', async () => {
  const storeCalls = [];
  const fixture = windowsCandidateFixture(
    Object.freeze({ path: 'bot/src/bot.js', sha256: '6'.repeat(64), size: 42 }),
    {
      openMutation() {
        storeCalls.push('open-mutation');
        throw lifecycleStoreError('SERVICE_STORE_ABSENT', 'open_service_store');
      },
      bootstrap() { storeCalls.push('bootstrap'); },
    },
  );
  delete fixture.request.configuration;
  fixture.request.acceptServiceDisruption = true;
  fixture.request.expected = {
    serviceGeneration: 1,
    resourceProof: '1'.repeat(64),
    currentManifestFingerprint: '2'.repeat(64),
    applicationSequenceFloor: 0,
    shawlSequenceFloor: 0,
  };
  await assert.rejects(fixture.lifecycle.update(fixture.request), (error) => error.code === 'SERVICE_STORE_ABSENT');
  assert.deepEqual(storeCalls, ['open-mutation']);
  assert.deepEqual(fixture.calls, []);
});

test('bootstrap failures with writes or manual-cleanup evidence propagate without reopening', async () => {
  const bootstrapError = lifecycleStoreError('SERVICE_MANUAL_CLEANUP', 'open_service_root', 1, true);
  const storeCalls = [];
  let fixture;
  const store = {
    openMutation() {
      storeCalls.push('open-mutation');
      throw lifecycleStoreError('SERVICE_STORE_ABSENT', 'open_service_store');
    },
    bootstrap() {
      storeCalls.push('bootstrap');
      throw bootstrapError;
    },
  };
  fixture = windowsCandidateFixture(
    Object.freeze({ path: 'bot/src/bot.js', sha256: '6'.repeat(64), size: 42 }),
    store,
  );
  await assert.rejects(fixture.lifecycle.install(fixture.request), (error) => error === bootstrapError);
  assert.deepEqual(storeCalls, ['open-mutation', 'bootstrap']);
  assert.deepEqual(fixture.calls, []);
});

test('bootstrap access-denied failures propagate without reopening mutation', async () => {
  const bootstrapError = lifecycleStoreError('SERVICE_ACCESS_DENIED', 'open_service_root');
  const storeCalls = [];
  const fixture = windowsCandidateFixture(
    Object.freeze({ path: 'bot/src/bot.js', sha256: '6'.repeat(64), size: 42 }),
    {
      openMutation() {
        storeCalls.push('open-mutation');
        throw lifecycleStoreError('SERVICE_STORE_ABSENT', 'open_service_store');
      },
      bootstrap() {
        storeCalls.push('bootstrap');
        throw bootstrapError;
      },
    },
  );
  await assert.rejects(fixture.lifecycle.install(fixture.request), (error) => error === bootstrapError);
  assert.deepEqual(storeCalls, ['open-mutation', 'bootstrap']);
  assert.deepEqual(fixture.calls, []);
});

test('bootstrap root collision reopens mutation only for the exact zero-write race contract', async () => {
  const storeCalls = [];
  let fixture;
  const store = {
    openMutation() {
      storeCalls.push('open-mutation');
      if (storeCalls.length === 1) {
        throw lifecycleStoreError('SERVICE_STORE_ABSENT', 'open_service_store');
      }
      return fixture.session;
    },
    bootstrap() {
      storeCalls.push('bootstrap');
      throw lifecycleStoreError('SERVICE_ALREADY_EXISTS', 'open_service_root');
    },
  };
  fixture = windowsCandidateFixture(
    Object.freeze({ path: 'bot/src/bot.js', sha256: '6'.repeat(64), size: 42 }),
    store,
  );
  await assert.rejects(fixture.lifecycle.install(fixture.request), (error) => error.name === 'ServiceLifecycleError' && error.cause === fixture.stoppedAtPlanner);
  assert.deepEqual(storeCalls, ['open-mutation', 'bootstrap', 'open-mutation']);
  assert.deepEqual(fixture.calls, ['plan-location:application', 'plan-location:shawl', 'plan', 'acquisition-close', 'session-close']);
});

test('bootstrap SERVICE_ALREADY_EXISTS without exact zero-write root evidence is not a race', async () => {
  for (const collision of [
    lifecycleStoreError('SERVICE_ALREADY_EXISTS', 'open_service_directory'),
    lifecycleStoreError('SERVICE_ALREADY_EXISTS', 'open_service_root', 1),
    lifecycleStoreError('SERVICE_ALREADY_EXISTS', 'open_service_root', 0, true),
  ]) {
    const storeCalls = [];
    const fixture = windowsCandidateFixture(
      Object.freeze({ path: 'bot/src/bot.js', sha256: '6'.repeat(64), size: 42 }),
      {
        openMutation() {
          storeCalls.push('open-mutation');
          throw lifecycleStoreError('SERVICE_STORE_ABSENT', 'open_service_store');
        },
        bootstrap() {
          storeCalls.push('bootstrap');
          throw collision;
        },
      },
    );
    await assert.rejects(fixture.lifecycle.install(fixture.request), (error) => error === collision);
    assert.deepEqual(storeCalls, ['open-mutation', 'bootstrap']);
    assert.deepEqual(fixture.calls, []);
  }
});

test('Windows candidate without an authenticated signed entrypoint digest fails closed before planning', async () => {
  for (const signedEntrypoint of [
    null,
    Object.freeze({ path: 'bot/src/other.js', sha256: '6'.repeat(64), size: 42 }),
    Object.freeze({ path: 'bot/src/bot.js', sha256: 'not-a-hash', size: 42 }),
    { path: 'bot/src/bot.js', sha256: '6'.repeat(64), size: 42 },
    Object.freeze({ path: 'bot/src/bot.js', sha256: '6'.repeat(64), size: 42, extra: true }),
  ]) {
    const fixture = windowsCandidateFixture(signedEntrypoint);
    await assert.rejects(fixture.lifecycle.install(fixture.request), (error) => error.code === 'SERVICE_PENDING' && error.writes === 0);
    assert.deepEqual(fixture.calls, ['plan-location:application', 'plan-location:shawl', 'acquisition-close', 'session-close']);
    assert.equal(fixture.session.writes, 0);
  }
});

test('all mutation schemas reject unknown fields before acquiring a session', async () => {
  const calls = [];
  const lifecycle = createServiceLifecycle({
    platform: 'linux', architecture: 'x64',
    store: { openMutation: () => { calls.push('open'); throw new Error('must not open'); } },
  });
  const base = { schemaVersion: 1, target: { component: 'bot' }, roles, unexpected: true };
  for (const operation of ['install', 'update', 'rollback', 'uninstall']) {
    await assert.rejects(lifecycle[operation](base), (error) => error.code === 'SERVICE_INVALID');
  }
  const recovery = { schemaVersion: 1, target: { component: 'bot' }, roles, expected: { transactionId: 'tx', journalFingerprint: '0'.repeat(64) }, acceptServiceDisruption: false, unexpected: true };
  await assert.rejects(lifecycle.recover(recovery), (error) => error.code === 'SERVICE_INVALID');
  assert.deepEqual(calls, []);
});

test('mutation dependency gaps refuse before opening or bootstrapping the store', async () => {
  const calls = [];
  const lifecycle = createServiceLifecycle({
    platform: 'linux', architecture: 'x64',
    store: {
      openMutation: () => { calls.push('open'); throw new Error('must not open'); },
      bootstrap: () => { calls.push('bootstrap'); throw new Error('must not bootstrap'); },
    },
    serviceController: {},
  });
  const request = {
    schemaVersion: 1, target: { component: 'bot' }, roles,
    source: { kind: 'offline', applicationManifestPath: '/m', applicationSignaturePath: '/s', applicationArchivePath: '/a' },
    configuration: { runtimePath: '/runtime', workingDirectory: '/work', homeDirectory: '/home', logDirectory: '/log', channelsConfig: '/channels', expectedHostSetFingerprint: '0'.repeat(64), expectedHostCount: 0 },
    expected: { serviceGeneration: 0, resourceProof: null, applicationSequenceFloor: 0 },
  };
  await assert.rejects(lifecycle.install(request), (error) => error.code === 'SERVICE_INVALID');
  assert.deepEqual(calls, []);
});

function initialLinuxInstallFixture() {
  const calls = [];
  const entries = [];
  const absent = () => ({ present: false, value: null });
  const configuration = {
    runtimePath: '/runtime', workingDirectory: '/work', homeDirectory: '/home',
    logDirectory: '/log', channelsConfig: '/channels',
    expectedHostSetFingerprint: '0'.repeat(64), expectedHostCount: 0,
  };
  const application = {
    target: { platform: 'linux', architecture: 'x64' },
    manifestFingerprint: 'a'.repeat(64), releaseSequence: 1,
    releaseTreeFingerprint: 'b'.repeat(64), compatibilityFingerprint: 'c'.repeat(64),
    archive: { sha256: 'd'.repeat(64) }, inventory: { treeFingerprint: 'b'.repeat(64) },
    entrypoints: { bot: 'bot/src/bot.js' },
  };
  const boundary = Object.assign(new Error('test stopped after the initial observation was admitted'), {
    code: 'SERVICE_INSTALL_BASELINE_TEST_STOP',
  });
  const session = {
    platform: 'linux', architecture: 'x64', component: 'bot', serviceKey: 'bot', writes: 0,
    readManifest: absent, readResourceProof: absent, readReferences: absent,
    readManualCleanup: absent, readStartupProof: absent, readSiblingReferences: () => [],
    readJournal: () => ({ entries, head: entries.length ? { present: true, value: entries.at(-1) } : absent(), pending: null }),
    assertFloorCas: () => ({ application: { floor: { committedSequence: 0 } } }),
    planArtifactLocation: ({ relativePath }) => Object.freeze({
      schemaVersion: 1, rootKind: 'releases', artifactFingerprint: application.archive.sha256, relativePath,
      absoluteRoot: '/opt/gjc-remote/releases',
      absolutePath: `/opt/gjc-remote/releases/${application.archive.sha256}/${relativePath}`,
      anchorIdentityFingerprint: '1'.repeat(64), intentFingerprint: '2'.repeat(64),
      missingSegments: [application.archive.sha256, 'bot', 'src'], existingDirectoryIdentity: null, writes: 0,
    }),
    appendJournal(value) { entries.push(value); this.writes += 1; calls.push(value.phase); },
    acceptProvisionalMetadata() { calls.push('metadata'); },
    publishCurrentMetadata: () => assert.fail('the fixture stops before activation'),
    publishManualCleanup: () => assert.fail('initial refusal has no transaction or manual marker'),
    readApplicationFloor: () => { throw boundary; },
    close: () => calls.push('session-close'),
  };
  const serviceController = {
    writes: 0,
    probeInitialInstall() {
      assert.equal(entries.length, 0);
      assert.equal(session.writes, 0);
      calls.push('initial-absence');
      return { platformPhase: 'absent' };
    },
    probe: () => assert.fail('a successful initial absence must not be followed by a full absent-unit probe'),
  };
  const lifecycle = createServiceLifecycle({
    platform: 'linux', architecture: 'x64', native: {}, store: { openMutation: () => session }, serviceController,
    acquisition: {
      readManifests: () => ({ application,
        signedEntrypoint: Object.freeze({ path: application.entrypoints.bot, sha256: '3'.repeat(64), size: 42 }) }),
      reserve: () => assert.fail('the fixture stops before sequence reservation'),
      publish: () => assert.fail('the fixture stops before release publication'),
      close: () => calls.push('acquisition-close'),
    },
    compatibility: () => {}, observeApplication: () => assert.fail('the fixture stops before startup'),
    planResource: () => ({
      trial: { resourceFingerprint: 'e'.repeat(64), resourceDescriptor: { name: 'gjc-remote-bot' } },
      final: { resourceFingerprint: 'f'.repeat(64), resourceDescriptor: { name: 'gjc-remote-bot' } },
    }),
  });
  const request = {
    schemaVersion: 1, target: { component: 'bot' }, roles, configuration,
    source: { kind: 'offline', applicationManifestPath: '/m', applicationSignaturePath: '/s', applicationArchivePath: '/a' },
    expected: { serviceGeneration: 0, resourceProof: null, applicationSequenceFloor: 0 },
  };
  return { lifecycle, session, serviceController, request, calls, entries, boundary };
}

test('Linux initial absence precedes prepared and its observation replaces the later full absent read', async () => {
  const fixture = initialLinuxInstallFixture();
  await assert.rejects(fixture.lifecycle.install(fixture.request), (error) => error.code === fixture.boundary.code);
  assert.deepEqual(fixture.calls, ['initial-absence', 'prepared', 'metadata', 'acquisition-close', 'session-close']);
  assert.equal(fixture.entries.length, 1);
  assert.equal(fixture.session.writes, 1);
});

for (const variant of ['foreign', 'partial', 'positive-writes', 'non-absent-result', 'missing-probe']) {
  test(`Linux initial ${variant} refusal leaves no prepared head or provisional metadata`, async () => {
    const fixture = initialLinuxInstallFixture();
    let code = variant === 'foreign' || variant === 'non-absent-result' ? 'SERVICE_STALE' : 'SERVICE_IO_FAILED';
    if (variant === 'non-absent-result') fixture.serviceController.probeInitialInstall = () => ({ platformPhase: 'final' });
    else if (variant === 'missing-probe') {
      delete fixture.serviceController.probeInitialInstall;
      code = 'SERVICE_INVALID';
    } else fixture.serviceController.probeInitialInstall = () => {
      fixture.serviceController.writes = variant === 'positive-writes' ? 3 : 0;
      throw Object.assign(new Error('test absence refusal'), { code, writes: fixture.serviceController.writes, ambiguous: fixture.serviceController.writes > 0 });
    };
    await assert.rejects(fixture.lifecycle.install(fixture.request), (error) =>
      error.code === code && error.writes === (variant === 'positive-writes' ? 3 : 0));
    assert.equal(fixture.entries.length, 0);
    assert.equal(fixture.session.writes, 0);
    assert.deepEqual(fixture.calls, ['acquisition-close', 'session-close']);
  });
}

for (const markerPersists of [true, false]) {
    test(`linux mutation retains its transaction for manual cleanup (receipt ${markerPersists})`, async () => {
      const platform = 'linux';
      const calls = [];
      const entries = [];
      let manualRecord;
      const absent = () => ({ present: false, value: null });
      const floor = () => ({ floor: { committedSequence: 0 } });
      const prefix = '';
      const configuration = {
        runtimePath: `${prefix}/runtime`, workingDirectory: `${prefix}/work`,
        homeDirectory: `${prefix}/home`, logDirectory: `${prefix}/log`,
        channelsConfig: `${prefix}/channels`,
        expectedHostSetFingerprint: '0'.repeat(64), expectedHostCount: 0,
      };
      const application = linuxApplicationManifest({
        manifestFingerprint: 'a'.repeat(64), archiveSha256: 'd'.repeat(64),
      });
      const session = {
        platform, architecture: 'x64', component: 'bot', serviceKey: 'bot', writes: 0,
        readManifest: absent, readResourceProof: absent, readReferences: absent,
        readManualCleanup: absent, readStartupProof: absent,
        readSiblingReferences: () => [],
        readJournal: () => ({
          entries,
          head: entries.length ? { present: true, value: entries.at(-1) } : absent(),
          pending: null,
        }),
        assertFloorCas: () => ({ application: floor() }),
        planArtifactLocation({ purpose, manifest, relativePath }) {
          assert.equal(purpose, 'application');
          assert.equal(manifest, application);
          assert.equal(relativePath, application.entrypoints.bot);
          assert.equal(this.writes, 0);
          return linuxLocationIntent(application);
        },
        appendJournal(value) { entries.push(value); this.writes += 1; return value; },
        acceptProvisionalMetadata() {
          throw Object.assign(new Error('injected metadata drift'), { code: 'SERVICE_STALE', ambiguous: true });
        },
        publishCurrentMetadata: () => assert.fail('must not activate a failed mutation'),
        publishManualCleanup(value) {
          manualRecord = value;
          this.writes += 1;
          return markerPersists ? { present: true, value } : absent();
        },
        close: () => calls.push('session-close'),
      };
      const acquisition = {
        readManifests: () => ({
          application,
          signedEntrypoint: Object.freeze({ path: application.entrypoints.bot, sha256: 'e'.repeat(64), size: 42 }),
        }),
        reserve: () => assert.fail('must not reserve after metadata failure'),
        publish: () => assert.fail('must not publish after metadata failure'),
        close: () => calls.push('acquisition-close'),
      };
      const lifecycle = createServiceLifecycle({
        platform, architecture: 'x64', native: {}, store: { openMutation: () => session },
        acquisition, compatibility: () => { calls.push('compatibility'); },
        observeApplication: () => assert.fail('must not start a failed mutation'),
        serviceController: {
          probeInitialInstall: () => { assert.equal(entries.length, 0); return { platformPhase: 'absent' }; },
          probe: () => ({ platformPhase: 'absent' }),
        },
        planResource: () => ({
          trial: { resourceFingerprint: 'e'.repeat(64), resourceDescriptor: { name: 'gjc-remote-bot' } },
          final: { resourceFingerprint: 'f'.repeat(64), resourceDescriptor: { name: 'gjc-remote-bot' } },
        }),
      });
      const source = {
        kind: 'offline', applicationManifestPath: `${prefix}/m`,
        applicationSignaturePath: `${prefix}/s`, applicationArchivePath: `${prefix}/a`,
      };
      await assert.rejects(lifecycle.install({
        schemaVersion: 1, target: { component: 'bot' },
        roles, configuration, source,
        expected: { serviceGeneration: 0, resourceProof: null, applicationSequenceFloor: 0 },
      }), (error) => {
        assert.equal(error.code, markerPersists ? 'SERVICE_STALE' : 'SERVICE_MANUAL_CLEANUP');
        assert.equal(error.ambiguous, true);
        assert.equal(error.writes, 2);
        return true;
      });
      assert.equal(entries.length, 1);
      assert.equal(manualRecord.transactionId, entries[0].transactionId);
      assert.equal(manualRecord.journalFingerprint, entries[0].transactionFingerprint);
      assert.equal(manualRecord.phase, 'prepared');
      assert.equal(manualRecord.expectedDisposition, 'absent');
      assert.equal(manualRecord.observedDisposition, 'torn');
      assert.equal(manualRecord.observedFingerprint, null);
      assert.deepEqual(calls, ['compatibility', 'acquisition-close', 'session-close']);
    });
}

test('a compatibility refusal precedes the transaction, journal head, provisional metadata and manual marker', async () => {
  const platform = 'linux';
  const calls = [];
  const entries = [];
  let manualRecord;
  const absent = () => ({ present: false, value: null });
  const floor = () => ({ floor: { committedSequence: 0 } });
  const prefix = '';
  const configuration = {
    runtimePath: `${prefix}/runtime`, workingDirectory: `${prefix}/work`,
    homeDirectory: `${prefix}/home`, logDirectory: `${prefix}/log`,
    channelsConfig: `${prefix}/channels`,
    expectedHostSetFingerprint: '0'.repeat(64), expectedHostCount: 0,
  };
  const application = linuxApplicationManifest({
    manifestFingerprint: 'a'.repeat(64), archiveSha256: 'd'.repeat(64),
  });
  const session = {
    platform, architecture: 'x64', component: 'bot', serviceKey: 'bot', writes: 0,
    readManifest: absent, readResourceProof: absent, readReferences: absent,
    readManualCleanup: absent, readStartupProof: absent,
    readSiblingReferences: () => [],
    readJournal: () => ({
      entries,
      head: entries.length ? { present: true, value: entries.at(-1) } : absent(),
      pending: null,
    }),
    assertFloorCas: () => ({ application: floor() }),
    planArtifactLocation({ purpose, manifest, relativePath }) {
      assert.equal(purpose, 'application');
      assert.equal(manifest, application);
      assert.equal(relativePath, application.entrypoints.bot);
      assert.equal(this.writes, 0);
      return linuxLocationIntent(application);
    },
    appendJournal(value) { entries.push(value); this.writes += 1; return value; },
    acceptProvisionalMetadata() {
      assert.fail('compatibility refusal must precede provisional metadata');
    },
    publishCurrentMetadata: () => assert.fail('must not activate a failed mutation'),
    publishManualCleanup(value) {
      manualRecord = value;
      this.writes += 1;
      return { present: true, value };
    },
    close: () => calls.push('session-close'),
  };
  const acquisition = {
    readManifests: () => ({
      application,
      signedEntrypoint: Object.freeze({ path: application.entrypoints.bot, sha256: 'e'.repeat(64), size: 42 }),
    }),
    reserve: () => assert.fail('must not reserve after metadata failure'),
    publish: () => assert.fail('must not publish after metadata failure'),
    close: () => calls.push('acquisition-close'),
  };
  const lifecycle = createServiceLifecycle({
    platform, architecture: 'x64', native: {}, store: { openMutation: () => session },
    acquisition, compatibility: () => { throw Object.assign(new Error('retained envelope drift'), { code: 'SERVICE_STALE', ambiguous: true, writes: 0 }); },
    observeApplication: () => assert.fail('must not start a failed mutation'),
    serviceController: {
      probeInitialInstall: () => assert.fail('compatibility refusal must precede initial absence'),
      probe: () => ({ platformPhase: 'absent' }),
    },
    planResource: () => ({
      trial: { resourceFingerprint: 'e'.repeat(64), resourceDescriptor: { name: 'gjc-remote-bot' } },
      final: { resourceFingerprint: 'f'.repeat(64), resourceDescriptor: { name: 'gjc-remote-bot' } },
    }),
  });
  const source = {
    kind: 'offline', applicationManifestPath: `${prefix}/m`,
    applicationSignaturePath: `${prefix}/s`, applicationArchivePath: `${prefix}/a`,
  };
  await assert.rejects(lifecycle.install({
    schemaVersion: 1, target: { component: 'bot' },
    roles, configuration, source,
    expected: { serviceGeneration: 0, resourceProof: null, applicationSequenceFloor: 0 },
  }), { code: 'SERVICE_STALE' });
  assert.equal(entries.length, 0);
  assert.equal(manualRecord, undefined);
  assert.equal(session.writes, 0);
  assert.deepEqual(calls, ['acquisition-close', 'session-close']);
});

function ownedMutationFixture(platform, { removalSubstep = platform === 'linux' ? 'observed' : 'intent' } = {}) {
  const calls = [];
  const absent = () => ({ present: false, value: null });
  const present = (value) => ({ present: true, value });
  const fixtureRoles = platform === 'win32' ? windowsRoles : roles;
  const prefix = platform === 'win32' ? 'C:' : '';
  const configuration = {
    runtimePath: `${prefix}/runtime`, workingDirectory: `${prefix}/work`,
    homeDirectory: `${prefix}/home`, logDirectory: `${prefix}/log`, channelsConfig: `${prefix}/channels`,
    expectedHostSetFingerprint: '0'.repeat(64), expectedHostCount: 0,
  };
  const application = platform === 'linux'
    ? linuxApplicationManifest({ manifestFingerprint: '8'.repeat(64) })
    : windowsApplicationManifest({ manifestFingerprint: '8'.repeat(64) });
  const shawl = windowsShawlManifest({ manifestFingerprint: '9'.repeat(64) });
  const tuple = { serviceKey: 'bot', component: 'bot', platform, architecture: 'x64' };
  const bindings = {
    serviceGeneration: 4, applicationManifestFingerprint: application.manifestFingerprint,
    shawlManifestFingerprint: platform === 'win32' ? shawl.manifestFingerprint : null,
    configurationFingerprint: serviceConfigurationFingerprint(configuration, { component: 'bot', platform }),
    rolesFingerprint: serviceRolesFingerprint(fixtureRoles, platform),
    platformState: buildServicePlatformState(platform, 'final'),
  };
  const resource = buildServiceResourceProof({
    ...tuple, ...bindings, operation: 'update', transactionId: 'tx-owned', transactionNonce: '2'.repeat(32),
    predecessorResourceProof: '3'.repeat(64), platformResourceFingerprint: 'd'.repeat(64),
  });
  const current = buildServiceManifest({
    ...tuple, ...bindings, configuration, roles: fixtureRoles,
    predecessorManifestFingerprint: '4'.repeat(64), resourceProof: resource.resourceProof,
  });
  const old = buildServiceOldProof({
    disposition: 'stable', manifestFingerprint: '4'.repeat(64), resourceProof: '3'.repeat(64),
    applicationManifestFingerprint: '5'.repeat(64), shawlManifestFingerprint: bindings.shawlManifestFingerprint,
    serviceGeneration: 3, activation: 'enabled',
  }, platform);
  const candidate = buildServiceCandidateProof({
    disposition: 'release', applicationManifestFingerprint: application.manifestFingerprint,
    shawlManifestFingerprint: bindings.shawlManifestFingerprint, releaseSequence: 1,
    releaseTreeFingerprint: application.inventory.treeFingerprint, compatibilityFingerprint: application.compatibilityFingerprint,
  }, platform);
  const final = buildServiceFinalProof({
    disposition: 'stable', manifestFingerprint: current.manifestFingerprint, resourceProof: resource.resourceProof,
    applicationManifestFingerprint: current.applicationManifestFingerprint, shawlManifestFingerprint: current.shawlManifestFingerprint,
    serviceGeneration: current.serviceGeneration, activation: 'enabled',
  }, platform);
  const transition = buildServiceTransitionProof({
    oldFingerprint: old.oldFingerprint, candidateFingerprint: candidate.candidateFingerprint,
    expectedBeforeResourceFingerprint: '6'.repeat(64), expectedAfterResourceFingerprint: resource.platformResourceFingerprint,
    platformResourceFingerprint: 'e'.repeat(64), platformState: buildServicePlatformState(platform, 'trial'),
  }, platform);
  const entries = [buildServiceTransaction({
    ...tuple, transactionId: resource.transactionId, transactionNonce: resource.transactionNonce, operation: 'update',
    serviceGeneration: current.serviceGeneration, old, candidate, transition, final,
    phase: 'committed', substep: 'observed', previousJournalFingerprint: '7'.repeat(64),
  })];
  let manifestReceipt = present(current);
  let resourceReceipt = present(resource);
  let references = absent();
  let tombstone = absent();
  let startup = platform === 'win32' ? present({ startupProof: '1'.repeat(64) }) : absent();
  let boundary = platform === 'win32' ? present({ boundaryFingerprint: '2'.repeat(64) }) : absent();
  const rawResourceSha256 = 'f'.repeat(64);
  const session = {
    ...tuple, writes: 0,
    readManifest: (slot) => slot === 'current' ? manifestReceipt : absent(),
    readResourceProof: (slot) => slot === 'current' ? resourceReceipt : absent(),
    readReferences: () => references,
    readManualCleanup: absent, readStartupProof: () => startup, readSiblingReferences: () => [],
    removeStartupProof(expected) {
      assert.equal(expected, startup);
      startup = absent();
      this.writes += 1;
      calls.push('remove-startup-proof');
    },
    readTrialBoundary: () => platform === 'win32' ? boundary : assert.fail('only Windows has a trial boundary'),
    removeTrialBoundary(expected) {
      // A proof without its boundary closes the store, and the store binds the
      // boundary to the latest transaction, which must still be the installation.
      assert.equal(expected, boundary);
      assert.equal(startup.present, false);
      assert.equal(entries.at(-1).phase, 'committed');
      boundary = absent();
      this.writes += 1;
      calls.push('remove-trial-boundary');
    },
    readJournal: () => ({ entries, head: present(entries.at(-1)), pending: null }),
    assertFloorCas(input) {
      calls.push('floor-cas');
      if (input.applicationSequenceFloor !== 1 || (platform === 'win32' && input.shawlSequenceFloor !== 1)) {
        throw lifecycleStoreError('SERVICE_STALE', 'assert_floor_cas');
      }
      return { application: { floor: { committedSequence: 1 } }, ...(platform === 'win32' ? { shawl: { floor: { committedSequence: 1 } } } : {}) };
    },
    appendJournal(value) {
      validateServiceTransaction(value);
      assert.equal(value.previousJournalFingerprint, entries.at(-1).transactionFingerprint);
      entries.push(value);
      this.writes += 1;
      calls.push(value.phase);
      return value;
    },
    acceptProvisionalMetadata: () => assert.fail('uninstall must not publish provisional metadata'),
    publishCurrentMetadata: () => assert.fail('uninstall must not publish current metadata'),
    readRetainedDeploymentEnvelope: ({ purpose }) => ({ manifest: purpose === 'application' ? application : shawl }),
    readPublicationReceipt: ({ slot, artifactKind }) => {
      assert.equal(slot, 'current');
      if (platform === 'linux') {
        assert.equal(artifactKind, 'application');
        return linuxApplicationPublication(application);
      }
      return artifactKind === 'application' ? windowsApplicationPublication(application) : windowsShawlPublication(shawl);
    },
    readTombstone: () => tombstone,
    publishTombstone(value, expected) {
      assert.equal(expected, tombstone);
      tombstone = present(value);
      this.writes += 1;
      calls.push('publish-tombstone');
      return tombstone;
    },
    publishReferences(value, expected) {
      assert.equal(expected, references);
      references = present(value);
      this.writes += 1;
      calls.push('publish-references');
      return references;
    },
    removeManifest(slot, expected) {
      assert.equal(slot, 'current');
      assert.equal(expected, manifestReceipt);
      manifestReceipt = absent();
      this.writes += 1;
      calls.push('remove-manifest');
    },
    removeResourceProof(slot, expected) {
      assert.equal(slot, 'current');
      assert.equal(expected, resourceReceipt);
      resourceReceipt = absent();
      this.writes += 1;
      calls.push('remove-resource-proof');
    },
    close: () => calls.push('session-close'),
  };
  const serviceController = {
    writes: 0,
    probe() {
      // The first probe checks the installed service before the journal is opened.
      assert.equal(entries.at(-1).phase, calls.includes('probe') ? 'prepared' : 'committed');
      calls.push('probe');
      return { platformPhase: 'final', resourceFingerprint: resource.platformResourceFingerprint, resourceDescriptor: { botUnitSha256: rawResourceSha256 },
        ...(platform === 'win32' ? { service: { runtime: { state: 'running', processId: 5000 } } } : {}) };
    },
    stopAndQuiesce(input) {
      // The real controllers check the substep too: Linux acts only on an observed
      // head, Windows records that edge itself.
      assert.equal(entries.at(-1).phase, 'transition-marker-intent');
      assert.equal(entries.at(-1).substep, platform === 'linux' ? 'observed' : 'intent');
      assert.deepEqual(input, { expectedResourceFingerprint: resource.platformResourceFingerprint });
      this.writes += 1;
      calls.push('stop');
    },
    removeResource(input) {
      assert.equal(entries.at(-1).phase, 'tombstoned');
      assert.equal(entries.at(-1).substep, removalSubstep);
      assert.equal(tombstone.present, true);
      assert.deepEqual(input, platform === 'linux'
        ? { expectedCurrentSha256: rawResourceSha256, siblings: [] }
        : { expectedResourceFingerprint: resource.platformResourceFingerprint });
      this.writes += 1;
      calls.push('remove-resource');
    },
  };
  const request = {
    schemaVersion: 1, target: { component: 'bot' }, roles: fixtureRoles, acceptServiceDisruption: true,
    expected: {
      serviceGeneration: current.serviceGeneration, resourceProof: current.resourceProof,
      currentManifestFingerprint: current.manifestFingerprint, applicationSequenceFloor: 1,
      ...(platform === 'win32' ? { shawlSequenceFloor: 1 } : {}),
    },
  };
  const lifecycle = createServiceLifecycle({ platform, architecture: 'x64', native: {}, store: { openMutation: () => session }, serviceController });
  return { lifecycle, session, serviceController, request, application, current, resource, entries, calls };
}

for (const platform of ['linux', 'win32']) {
  test(`${platform} owned uninstall commits an absent generation-zero final proof and an incremented transaction`, async () => {
    const fixture = ownedMutationFixture(platform);
    const { current, session, serviceController, entries, calls } = fixture;
    const receipt = await fixture.lifecycle.uninstall(fixture.request);
    assert.equal(receipt.serviceGeneration, current.serviceGeneration + 1);
    assert.equal(receipt.writes, session.writes + serviceController.writes);
    assert.equal(serviceController.writes, 2);
    const final = buildServiceFinalProof({
      disposition: 'absent', manifestFingerprint: null, resourceProof: null,
      applicationManifestFingerprint: null, shawlManifestFingerprint: null,
      serviceGeneration: 0, activation: 'disabled-not-startable',
    }, platform);
    for (const entry of entries.slice(1)) {
      assert.equal(entry.operation, 'uninstall');
      assert.equal(entry.old.serviceGeneration, current.serviceGeneration);
      assert.equal(entry.serviceGeneration, current.serviceGeneration + 1);
      assert.deepEqual(entry.final, final);
    }
    assert.equal(session.readTombstone().value.serviceGeneration, current.serviceGeneration + 1);
    assert.equal(session.readTombstone().value.resourceProof, current.resourceProof);
    assert.equal(session.readTombstone().value.currentManifestFingerprint, current.manifestFingerprint);
    assert.equal(session.readReferences().value.serviceGeneration, current.serviceGeneration + 1);
    assert.equal(session.readReferences().value.current, null);
    assert.equal(session.readReferences().value.previous, null);
    assert.equal(session.readReferences().value.provisional, null);
    assert.equal(session.readManifest('current').present, false);
    assert.equal(session.readResourceProof('current').present, false);
    assert.deepEqual(calls, [
      ...(platform === 'linux' ? [
        'floor-cas', 'probe', 'prepared', 'probe', 'transition-marker-intent', 'transition-marker-intent', 'stop',
        'tombstoned', 'publish-tombstone', 'tombstoned',
      ] : [
        'floor-cas', 'probe', 'remove-startup-proof', 'remove-trial-boundary',
        'prepared', 'probe', 'transition-marker-intent', 'stop', 'tombstoned', 'publish-tombstone',
      ]),
      'remove-resource', 'publish-references', 'references-released',
      'remove-manifest', 'remove-resource-proof', 'committed', 'session-close',
    ]);
  });

  for (const variant of ['stale-generation', 'stale-resource', 'stale-manifest', 'stale-floor', 'foreign-roles', 'resource-roles', 'configuration', 'pending-journal']) {
    test(`${platform} uninstall refuses ${variant} before journal writes or service controller mutation`, async () => {
      const fixture = ownedMutationFixture(platform);
      const { request, session, current, resource, entries } = fixture;
      let code = 'SERVICE_STALE';
      if (variant === 'stale-generation') request.expected.serviceGeneration -= 1;
      if (variant === 'stale-resource') request.expected.resourceProof = '0'.repeat(64);
      if (variant === 'stale-manifest') request.expected.currentManifestFingerprint = '0'.repeat(64);
      if (variant === 'stale-floor') request.expected.applicationSequenceFloor = 0;
      if (variant === 'foreign-roles') {
        const kind = platform === 'win32' ? 'sid' : 'uid';
        request.roles = { ...request.roles, management: { kind, value: platform === 'win32' ? 'S-1-5-21-2001' : 'uid:2001' } };
        code = 'SERVICE_SCOPE_MISMATCH';
      }
      if (variant === 'resource-roles') {
        session.readResourceProof = () => ({ present: true, value: { ...resource, rolesFingerprint: '0'.repeat(64) } });
        code = 'SERVICE_SCOPE_MISMATCH';
      }
      if (variant === 'configuration') {
        session.readManifest = () => ({ present: true, value: { ...current, configurationFingerprint: '0'.repeat(64) } });
        code = 'SERVICE_SCOPE_MISMATCH';
      }
      if (variant === 'pending-journal') {
        session.readJournal = () => ({ entries, head: { present: true, value: entries.at(-1) }, pending: {} });
        code = 'SERVICE_PENDING';
      }
      await assert.rejects(fixture.lifecycle.uninstall(request), { code });
      assert.equal(session.writes, 0);
      assert.equal(fixture.serviceController.writes, 0);
      assert.equal(entries.length, 1);
      assert.deepEqual(fixture.calls, ['floor-cas', 'session-close']);
    });
  }
}

for (const operation of ['install', 'update', 'rollback']) test(`${operation} binds the stable final proof to the incremented service manifest (rc14 domain regression)`, async () => {
  // Regression pin for the rc14 defect where #mutate wrote the application
  // deployment-manifest fingerprint into final.manifestFingerprint while the
  // store guard (service-store.js accept_provisional_metadata) requires the
  // service manifest self-fingerprint — every genuine install/update/rollback
  // died with SERVICE_SCOPE_MISMATCH before service controller.probe.  Store unit tests
  // construct `final` in the correct domain and cannot see this coupling
  // defect, so this session doubles the guard's seven comparisons exactly;
  // the fixture keeps both fingerprint domains distinct so the wrong domain
  // cannot pass vacuously.
  const platform = 'linux';
  const calls = [];
  const entries = [];
  const absent = () => ({ present: false, value: null });
  const floor = () => ({ floor: { committedSequence: 0 } });
  const configuration = {
    runtimePath: '/runtime', workingDirectory: '/work',
    homeDirectory: '/home', logDirectory: '/log',
    channelsConfig: '/channels',
    expectedHostSetFingerprint: '0'.repeat(64), expectedHostCount: 0,
  };
  const applicationManifestFingerprint = 'a'.repeat(64);
  const application = linuxApplicationManifest({
    manifestFingerprint: applicationManifestFingerprint, archiveSha256: 'd'.repeat(64),
  });
  const applicationPublication = linuxApplicationPublication(application);
  const owned = ownedMutationFixture(platform);
  if (operation !== 'install') entries.push(owned.entries[0]);
  let provisional;
  const session = {
    platform, architecture: 'x64', component: 'bot', serviceKey: 'bot', writes: 0,
    readManifest: operation === 'install' ? absent : owned.session.readManifest,
    readResourceProof: operation === 'install' ? absent : owned.session.readResourceProof,
    readReferences: operation === 'rollback'
      ? () => ({ present: true, value: { previous: { serviceGeneration: 3, artifacts: [applicationPublication.binding] } } })
      : absent,
    readManualCleanup: absent, readStartupProof: absent,
    readSiblingReferences: () => [],
    readJournal: () => ({
      entries,
      head: entries.length ? { present: true, value: entries.at(-1) } : absent(),
      pending: null,
    }),
    assertFloorCas: () => ({ application: floor() }),
    planArtifactLocation({ purpose, manifest, relativePath }) {
      assert.equal(purpose, 'application');
      assert.equal(manifest, application);
      assert.equal(relativePath, application.entrypoints.bot);
      assert.equal(this.writes, 0);
      return linuxLocationIntent(application);
    },
    readRetainedDeploymentEnvelope: ({ purpose, manifestFingerprint }) => {
      assert.equal(purpose, 'application');
      if (operation === 'update') {
        // An update compares its number with the one of the installed release.
        assert.equal(manifestFingerprint, owned.current.applicationManifestFingerprint);
        return { manifest: { manifestFingerprint, releaseSequence: application.releaseSequence - 1 } };
      }
      assert.equal(manifestFingerprint, applicationManifestFingerprint);
      return { manifest: application };
    },
    readApplicationFloor: () => ({ floor: { committedSequence: 0, highestReservedSequence: 0, highestReservedManifestFingerprint: null } }),
    readPublicationReceipt: ({ slot, artifactKind }) => {
      assert.equal(slot, 'previous');
      assert.equal(artifactKind, 'application');
      return applicationPublication;
    },
    assertApplicationRollback: ({ manifest, publication }) => {
      assert.equal(manifest.manifestFingerprint, applicationManifestFingerprint);
      assert.equal(publication, applicationPublication);
      assert.equal(publication.binding.manifestFingerprint, applicationManifestFingerprint);
      calls.push('rollback-verified');
    },
    appendJournal(value) { entries.push(value); this.writes += 1; return value; },
    acceptProvisionalMetadata({ transaction, manifest, resource }) {
      // Mirror of the store guard comparisons (service-store.js
      // accept_provisional_metadata); drift here must fail exactly like the
      // production guard.
      if (manifest.resourceProof !== resource.resourceProof ||
          manifest.serviceGeneration !== transaction.serviceGeneration ||
          resource.serviceGeneration !== transaction.serviceGeneration ||
          manifest.manifestFingerprint !== transaction.final.manifestFingerprint ||
          resource.resourceProof !== transaction.final.resourceProof ||
          manifest.applicationManifestFingerprint !== transaction.final.applicationManifestFingerprint ||
          resource.applicationManifestFingerprint !== transaction.final.applicationManifestFingerprint) {
        throw lifecycleStoreError('SERVICE_SCOPE_MISMATCH', 'accept_provisional_metadata', this.writes);
      }
      provisional = { transaction, manifest, resource };
      if (operation === 'install') throw probeStop;
      return Object.freeze({ transactionFingerprint: transaction.transactionFingerprint });
    },
    publishCurrentMetadata: () => assert.fail('probe stop precedes current metadata publication'),
    publishManualCleanup(value) { this.writes += 1; return { present: true, value }; },
    close: () => calls.push('session-close'),
  };
  const acquisition = {
    readManifests: () => ({
      application,
      signedEntrypoint: Object.freeze({ path: application.entrypoints.bot, sha256: applicationPublication.locations[0].fileSha256, size: 42 }),
    }),
    reserve: () => assert.fail('probe stop precedes sequence reservation'),
    publish: () => assert.fail('probe stop precedes release publication'),
    close: () => calls.push('acquisition-close'),
  };
  const probeStop = Object.assign(new Error('fixture stops after provisional metadata'), { code: 'SERVICE_PROBE_STOP_FIXTURE' });
  const lifecycle = createServiceLifecycle({
    platform, architecture: 'x64', native: {}, store: { openMutation: () => session },
    acquisition, compatibility: () => {},
    observeApplication: () => assert.fail('probe stop precedes application observation'),
    serviceController: {
      probeInitialInstall: () => { assert.equal(entries.length, 0); return { platformPhase: 'absent' }; },
      probe: () => {
        // The running service is observed before `prepared`, and once more after it.
        if (entries.at(-1)?.phase === 'committed') {
          return { platformPhase: 'final', resourceFingerprint: owned.session.readResourceProof('current').value.platformResourceFingerprint };
        }
        throw probeStop;
      },
    },
    planResource: ({ release }) => {
      assert.equal(release.entrypointPath, applicationPublication.locations[0].absolutePath);
      assert.equal(release.entrypointSha256, applicationPublication.locations[0].fileSha256);
      if (operation === 'rollback') assert.equal(release.publicationReceipts.application.publication, applicationPublication);
      return {
        trial: { resourceFingerprint: 'e'.repeat(64), resourceDescriptor: { name: 'gjc-remote-bot' } },
        final: { resourceFingerprint: 'f'.repeat(64), resourceDescriptor: { name: 'gjc-remote-bot' } },
      };
    },
  });
  const source = {
    kind: 'offline', applicationManifestPath: '/m',
    applicationSignaturePath: '/s', applicationArchivePath: '/a',
  };
  const expected = operation === 'install'
    ? { serviceGeneration: 0, resourceProof: null, applicationSequenceFloor: 0 }
    : {
      serviceGeneration: owned.current.serviceGeneration, resourceProof: owned.current.resourceProof,
      currentManifestFingerprint: owned.current.manifestFingerprint,
      ...(operation === 'rollback' ? { predecessorManifestFingerprint: applicationManifestFingerprint } : { applicationSequenceFloor: 0 }),
    };
  await assert.rejects(lifecycle[operation]({
    schemaVersion: 1, target: { component: 'bot' },
    roles,
    ...(operation === 'install' ? { configuration } : {}),
    ...(operation === 'rollback' ? {} : { source }),
    ...(operation === 'install' ? {} : { acceptServiceDisruption: true }),
    expected,
  }), (error) => error.code === 'SERVICE_PROBE_STOP_FIXTURE');
  assert.ok(provisional, 'provisional metadata admission must run before the probe stop');
  assert.equal(provisional.transaction.final.manifestFingerprint, provisional.manifest.manifestFingerprint);
  assert.notEqual(provisional.manifest.manifestFingerprint, applicationManifestFingerprint);
  assert.equal(provisional.transaction.final.applicationManifestFingerprint, applicationManifestFingerprint);
  assert.equal(provisional.manifest.applicationManifestFingerprint, applicationManifestFingerprint);
  const generation = expected.serviceGeneration + 1;
  assert.equal(provisional.transaction.old.serviceGeneration, expected.serviceGeneration);
  assert.equal(provisional.transaction.serviceGeneration, generation);
  assert.equal(provisional.transaction.final.disposition, 'stable');
  assert.equal(provisional.transaction.final.activation, 'enabled');
  assert.equal(provisional.transaction.final.serviceGeneration, generation);
  assert.equal(provisional.manifest.serviceGeneration, generation);
  assert.equal(provisional.resource.serviceGeneration, generation);
  assert.equal(entries.length, operation === 'install' ? 1 : 2);
  assert.equal(entries.at(-1).phase, 'prepared');
  assert.equal(session.writes, 1);
  assert.deepEqual(calls, operation === 'rollback' ? ['rollback-verified', 'session-close'] : ['acquisition-close', 'session-close']);
});

for (const variant of ['durable-phase', 'missing-phase', 'mismatched-phase', 'pending', 'boundary-prefix']) {
  test(`windows recovery consumer requires durable phase and actionable classification (${variant})`, async () => {
    const prepared = recoveryTransaction('prepared', 'install', 'win32');
    const head = recoveryTransaction('trial-start-intent', 'install', 'win32');
    assert.equal(head.previousJournalFingerprint, prepared.transactionFingerprint);
    const configuration = {
      runtimePath: 'C:/runtime', workingDirectory: 'C:/work', homeDirectory: 'C:/home',
      logDirectory: 'C:/log', channelsConfig: 'C:/channels',
      expectedHostSetFingerprint: '7'.repeat(64), expectedHostCount: 0,
    };
    const application = { ...windowsApplicationManifest({ manifestFingerprint: head.candidate.applicationManifestFingerprint }), configuration };
    const shawl = windowsShawlManifest({ manifestFingerprint: head.candidate.shawlManifestFingerprint });
    const publications = { application: windowsApplicationPublication(application), shawl: windowsShawlPublication(shawl) };
    const absent = () => ({ present: false, value: null });
    const calls = [];
    const markers = [];
    let boundaryReceipt = absent();
    const session = {
      platform: 'win32', architecture: 'x64', component: 'bot', serviceKey: 'bot', writes: 0,
      readJournal: () => ({ entries: [prepared, head], head: { present: true, value: head }, pending: null }),
      readManifest: absent, readManualCleanup: absent,
      readRetainedDeploymentEnvelope: ({ purpose }) => ({ manifest: purpose === 'application' ? application : shawl }),
      readPublicationReceipt: ({ slot, artifactKind }) => {
        assert.equal(slot, 'provisional');
        return publications[artifactKind];
      },
      appendJournal: () => assert.fail('classifier admission must not replay the journal'),
      publishTrialBoundary(value, expected) {
        assert.equal(expected, boundaryReceipt);
        if (boundaryReceipt.present) validateServiceTrialBoundarySuccessor(boundaryReceipt.value, value);
        boundaryReceipt = { present: true, value };
        this.writes += 1;
        calls.push(`boundary:${value.phase}`);
      },
      publishManualCleanup(value) {
        markers.push(value);
        this.writes += 1;
        return { present: true, value };
      },
      close: () => calls.push('close'),
    };
    const classification = {
      classification: variant === 'pending' ? 'pending' : variant === 'boundary-prefix' ? 'resume' : 'manual-cleanup',
      platformPhase: 'trial', reason: 'platform-evidence-gap',
      ...(variant === 'missing-phase' ? {} : { phase: variant === 'mismatched-phase' ? 'trial-running' : head.phase }),
    };
    const lifecycle = createServiceLifecycle({
      platform: 'win32', architecture: 'x64', native: {}, store: { openRecovery: () => session },
      observeApplication: () => assert.fail('false recovery must not replay a startup observer'),
      serviceController: {
        recoverTrialState: () => {
          calls.push('classify');
          if (variant === 'boundary-prefix') {
            const cursor = buildServiceCursorSet({
              bootFingerprint: '3'.repeat(64), serviceKey: 'bot', configFingerprint: '4'.repeat(64),
              families: ['wrapper', 'child'].map((family, index) => ({
                family, baseName: `gjc-remote-bot-${family}`,
                directoryIdentityFingerprint: String(index + 5).repeat(64),
                files: [], nextLogicalOffset: 0, partialLineBytes: 0, absenceFingerprint: '7'.repeat(64),
              })),
            });
            const fields = {
              serviceKey: 'bot', transactionId: head.transactionId, transactionNonce: head.transactionNonce,
              transitionFingerprint: head.transition.transitionFingerprint,
              attempt: 1, revision: 1, previousBoundaryFingerprint: null,
              phase: 'captured', bootFingerprint: cursor.bootFingerprint,
              startTickMs: 10, lastTickMs: 10,
              applicationManifestFingerprint: head.candidate.applicationManifestFingerprint,
              resourceFingerprint: head.transition.platformResourceFingerprint,
              effectiveConfigFingerprint: cursor.configFingerprint, configSourceIdentityFingerprint: '8'.repeat(64),
              wrapperEpochFingerprint: null, childEpochFingerprint: null, initialCursor: cursor, childCursor: null,
            };
            const captured = buildServiceTrialBoundary(fields);
            session.publishTrialBoundary(captured, boundaryReceipt);
            session.publishTrialBoundary(buildServiceTrialBoundary({
              ...fields, revision: 2, previousBoundaryFingerprint: captured.boundaryFingerprint,
              phase: 'observed', wrapperEpochFingerprint: '9'.repeat(64), childEpochFingerprint: '0'.repeat(64),
              childCursor: cursor,
            }), boundaryReceipt);
          }
          return classification;
        },
        probe: () => { calls.push('probe'); return { platformPhase: 'trial', resourceFingerprint: head.transition.platformResourceFingerprint }; },
        startTrial: () => assert.fail('manual or pending classifiers cannot start a trial'),
      },
    });
    await assert.rejects(lifecycle.recover({
      schemaVersion: 1, target: { component: 'bot' }, roles: windowsRoles,
      expected: { transactionId: head.transactionId, journalFingerprint: head.transactionFingerprint },
      acceptServiceDisruption: false,
    }), {
      code: variant === 'durable-phase' ? 'SERVICE_MANUAL_CLEANUP' : 'SERVICE_PENDING',
      writes: variant === 'boundary-prefix' ? 2 : variant === 'durable-phase' ? 1 : 0,
    });
    assert.deepEqual(calls, variant === 'boundary-prefix'
      ? ['classify', 'boundary:captured', 'boundary:observed', 'close']
      : variant === 'durable-phase' ? ['classify', 'probe', 'close'] : ['classify', 'close']);
    assert.equal(session.writes, variant === 'boundary-prefix' ? 2 : variant === 'durable-phase' ? 1 : 0);
    assert.equal(markers.length, variant === 'durable-phase' ? 1 : 0);
    if (markers.length) {
      assert.equal(markers[0].phase, head.phase);
      assert.equal(markers[0].journalFingerprint, head.transactionFingerprint);
      assert.equal(markers[0].transactionId, head.transactionId);
      assert.equal(markers[0].blockedUntilOperatorAction, true);
    }
  });
}

// In-memory Linux contract fixtures only: the real lifecycle performs recovery,
// while explicit session/service controller doubles model durable writes and phase receipts.
// They do not qualify native locks, filesystem CAS, startup epochs, or systemd.
function recoverySuccessFixture(classifier, recoveryClassification = classifier === 'uninstall' ? 'continue' : classifier, options = {}) {
  // recover still removes at tombstoned/intent. The real Linux controller refuses
  // that head, so these recoveries hold only for this fake controller (#240).
  const { session, serviceController, application: oldApplication, current, resource, entries, calls } =
    ownedMutationFixture('linux', { removalSubstep: 'intent' });
  const seed = recoveryTransaction('prepared');
  const uninstall = classifier === 'uninstall';
  const operation = uninstall ? 'uninstall' : 'update';
  const generation = current.serviceGeneration + 1;
  const old = buildServiceOldProof({
    disposition: 'stable', manifestFingerprint: current.manifestFingerprint,
    resourceProof: current.resourceProof, applicationManifestFingerprint: current.applicationManifestFingerprint,
    shawlManifestFingerprint: null, serviceGeneration: current.serviceGeneration, activation: 'enabled',
  }, 'linux');
  const candidate = uninstall ? buildServiceCandidateProof({
    disposition: 'none', applicationManifestFingerprint: null, shawlManifestFingerprint: null,
    releaseSequence: 0, releaseTreeFingerprint: null, compatibilityFingerprint: null,
  }, 'linux') : seed.candidate;
  const finalResource = uninstall ? null : buildServiceResourceProof({
    ...resource, operation, serviceGeneration: generation,
    applicationManifestFingerprint: candidate.applicationManifestFingerprint,
    transactionId: seed.transactionId, transactionNonce: seed.transactionNonce,
    predecessorResourceProof: resource.resourceProof, platformResourceFingerprint: '6'.repeat(64),
  });
  const finalManifest = uninstall ? null : buildServiceManifest({
    ...current, serviceGeneration: generation,
    applicationManifestFingerprint: candidate.applicationManifestFingerprint,
    predecessorManifestFingerprint: current.manifestFingerprint, resourceProof: finalResource.resourceProof,
  });
  const final = buildServiceFinalProof(uninstall ? {
    disposition: 'absent', manifestFingerprint: null, resourceProof: null,
    applicationManifestFingerprint: null, shawlManifestFingerprint: null,
    serviceGeneration: 0, activation: 'disabled-not-startable',
  } : {
    disposition: 'stable', manifestFingerprint: finalManifest.manifestFingerprint,
    resourceProof: finalResource.resourceProof, applicationManifestFingerprint: candidate.applicationManifestFingerprint,
    shawlManifestFingerprint: null, serviceGeneration: generation, activation: 'enabled',
  }, 'linux');
  const transition = buildServiceTransitionProof({
    oldFingerprint: old.oldFingerprint, candidateFingerprint: candidate.candidateFingerprint,
    expectedBeforeResourceFingerprint: resource.platformResourceFingerprint,
    expectedAfterResourceFingerprint: finalResource?.platformResourceFingerprint ?? null,
    platformResourceFingerprint: seed.transition.platformResourceFingerprint,
    platformState: buildServicePlatformState('linux', 'trial'),
  }, 'linux');
  const prepared = buildServiceTransaction({
    ...seed, operation, serviceGeneration: generation, old, candidate, transition, final,
    previousJournalFingerprint: entries.at(-1).transactionFingerprint,
  });
  const phase = options.phase ?? (uninstall ? 'quiescent' : classifier === 'resume' ? 'trial-start-intent' : 'startup-observed');
  let predecessor = prepared;
  const metadataTail = uninstall && ['resource-removed', 'references-released'].includes(phase);
  entries.push(prepared);
  if (metadataTail) {
    for (const priorPhase of phase === 'resource-removed' ? ['tombstoned'] : ['tombstoned', 'resource-removed']) {
      predecessor = buildServiceTransaction({
        ...prepared, phase: priorPhase, substep: priorPhase === 'tombstoned' ? 'intent' : 'observed',
        previousJournalFingerprint: predecessor.transactionFingerprint,
      });
      entries.push(predecessor);
    }
  }
  const head = phase === 'prepared' ? prepared : buildServiceTransaction({
    ...prepared,
    phase,
    substep: options.substep ?? (classifier === 'resume' ? 'intent' : 'observed'),
    previousJournalFingerprint: predecessor.transactionFingerprint,
  });
  if (head !== prepared) entries.push(head);
  const initialEntries = entries.slice();
  const absent = () => ({ present: false, value: null });
  const present = (value) => ({ present: true, value });
  const retainedManifest = uninstall ? null : Object.freeze({
    ...linuxApplicationManifest({
      manifestFingerprint: candidate.applicationManifestFingerprint,
      archiveSha256: '4'.repeat(64), releaseSequence: candidate.releaseSequence,
      treeFingerprint: candidate.releaseTreeFingerprint,
      compatibilityFingerprint: candidate.compatibilityFingerprint,
    }),
    configuration: current.configuration,
  });
  const oldPublication = linuxApplicationPublication(oldApplication);
  const candidatePublication = uninstall ? null : linuxApplicationPublication(retainedManifest, { rootInode: '2' });
  // Model an already retained candidate receipt, including its protected slot.
  // This does not claim acquisition-only heads can create that slot on recovery.
  let references = present(buildServiceReferenceRecord({
    component: 'bot', serviceKey: 'bot', platform: 'linux', architecture: 'x64',
    serviceGeneration: phase === 'references-released' ? generation : current.serviceGeneration,
    current: phase === 'references-released' ? null : buildServiceReferenceSlot({
      serviceGeneration: current.serviceGeneration, transactionId: resource.transactionId,
      transactionNonce: resource.transactionNonce, artifacts: [oldPublication.binding],
    }, { platform: 'linux', component: 'bot' }),
    previous: null,
    provisional: uninstall ? null : buildServiceReferenceSlot({
      serviceGeneration: generation, transactionId: head.transactionId,
      transactionNonce: head.transactionNonce, artifacts: [candidatePublication.binding],
    }, { platform: 'linux', component: 'bot' }),
  }));
  let manifestReceipt = present(current);
  let resourceReceipt = present(resource);
  session.readReferences = () => references;
  session.publishReferences = function (value, expected) {
    assert.equal(expected, references);
    references = present(value);
    this.writes += 1;
    calls.push('publish-references');
    return references;
  };
  session.readApplicationFloor = () => ({ floor: { committedSequence: 1 } });
  session.readPublicationReceipt = ({ slot, artifactKind }) => {
    assert.equal(slot, 'provisional');
    assert.equal(artifactKind, 'application');
    const binding = references.value[slot]?.artifacts.find((artifact) => artifact.artifactKind === artifactKind);
    if (!binding) throw lifecycleStoreError('SERVICE_STALE', 'read_publication_receipt', session.writes);
    assert.deepEqual(binding, candidatePublication.binding);
    return candidatePublication;
  };
  session.readRetainedDeploymentEnvelope = ({ purpose, manifestFingerprint }) => {
    assert.equal(purpose, 'application');
    assert.equal(manifestFingerprint, candidate.applicationManifestFingerprint);
    return { manifest: retainedManifest };
  };
  if (metadataTail) {
    const tombstone = present(buildServiceTombstone({
      component: 'bot', serviceKey: 'bot', platform: 'linux', architecture: 'x64',
      serviceGeneration: generation, transactionId: head.transactionId,
      transactionFingerprint: entries.find(entry => entry.phase === 'tombstoned').transactionFingerprint,
      resourceProof: old.resourceProof, currentManifestFingerprint: old.manifestFingerprint,
      applicationSequenceFloor: 1, shawlSequenceFloor: null,
    }));
    session.readTombstone = () => tombstone;
  }
  if (!uninstall) {
    session.readManifest = (slot) => slot === 'current' ? manifestReceipt : absent();
    session.readResourceProof = (slot) => slot === 'current' ? resourceReceipt : absent();
    session.publishCurrentMetadata = function (input) {
      assert.equal(entries.at(-1).phase, 'activation-observed');
      assert.equal(input.transaction, entries.at(-1));
      assert.equal(input.expectedManifest, manifestReceipt);
      assert.equal(input.expectedResource, resourceReceipt);
      assert.deepEqual(input.manifest, finalManifest);
      assert.deepEqual(input.resource, finalResource);
      manifestReceipt = present(input.manifest);
      resourceReceipt = present(input.resource);
      this.writes += 1;
      calls.push('publish-current');
    };
  }
  const appendServiceControllerPhase = (phase, substep = 'observed') => {
    const previous = entries.at(-1);
    session.appendJournal(buildServiceTransaction({
      ...previous, phase, substep, previousJournalFingerprint: previous.transactionFingerprint,
    }));
  };
  const trial = { resourceFingerprint: transition.platformResourceFingerprint };
  const observeApplication = () => { calls.push('observe-application'); return { ready: true }; };
  serviceController.recoverTrialState = () => {
    calls.push('classify');
    return { classification: recoveryClassification, phase: head.phase, trial };
  };
  serviceController.probe = () => {
    calls.push('probe');
    return { platformPhase: 'trial', resourceFingerprint: transition.platformResourceFingerprint, resourceDescriptor: { botUnitSha256: 'f'.repeat(64) } };
  };
  if (uninstall) {
    serviceController.publishSuppressedResource = () => assert.fail('uninstall recovery must not publish a candidate resource');
    serviceController.stopAndQuiesce = function (input) {
      assert.equal(recoveryClassification, 'stop-and-continue');
      assert.equal(entries.at(-1).phase, 'quiescent');
      assert.deepEqual(input, { expectedResourceFingerprint: transition.platformResourceFingerprint });
      appendServiceControllerPhase('stopping', 'intent');
      this.writes += 1;
      calls.push('stop');
      appendServiceControllerPhase('quiescent');
    };
  }
  serviceController.startTrial = function (input) {
    assert.equal(uninstall || classifier === 'resume-activation', false);
    assert.deepEqual(input, { expectedResourceFingerprint: transition.platformResourceFingerprint });
    if (classifier === 'retrial') appendServiceControllerPhase('trial-start-intent', 'intent');
    appendServiceControllerPhase('trial-start-observed');
    this.writes += 1;
    calls.push('start-trial');
    return trial;
  };
  serviceController.runStartupGate = async ({ trial: suppliedTrial, observeApplication: observe }) => {
    assert.equal(uninstall, false);
    assert.equal(suppliedTrial, trial);
    assert.equal(observe, observeApplication);
    assert.deepEqual(await observe(), { ready: true });
    if (classifier !== 'resume-activation') appendServiceControllerPhase('startup-observed');
    calls.push('startup-gate');
  };
  serviceController.armFinalRestart = function (input) {
    assert.equal(uninstall, false);
    assert.equal(entries.at(-1).phase, 'startup-observed');
    assert.deepEqual(input, {
      release: { entrypointPath: candidatePublication.locations[0].absolutePath, applicationManifestFingerprint: candidate.applicationManifestFingerprint },
      siblings: [],
    });
    this.writes += 1;
    calls.push('arm-final');
  };
  serviceController.enableFinal = function (input) {
    assert.equal(uninstall, false);
    assert.deepEqual(input, { siblings: [] });
    appendServiceControllerPhase('activation-observed');
    this.writes += 1;
    calls.push('enable-final');
    return { resourceFingerprint: finalResource.platformResourceFingerprint };
  };
  const lifecycle = createServiceLifecycle({
    platform: 'linux', architecture: 'x64', native: {},
    store: { openRecovery: () => { calls.push('open-recovery'); return session; } },
    serviceController, observeApplication,
    ...options.lifecycleOptions,
  });
  const request = {
    schemaVersion: 1, target: { component: 'bot' }, roles,
    expected: { transactionId: head.transactionId, journalFingerprint: head.transactionFingerprint },
    acceptServiceDisruption: true,
  };
  return { lifecycle, request, session, serviceController, entries, initialEntries, head, current, finalManifest, finalResource, calls };
}

async function publicRecovery(fixture, boundary) {
  const options = {
    argv: ['recover'], input: canonicalJsonBytes(fixture.request), lifecycle: fixture.lifecycle,
    platform: 'linux', architecture: 'x64',
  };
  if (boundary === 'cli') {
    const receipt = await runServiceCli(options);
    return { receipt, serialized: serviceReceiptBytes(receipt).toString('utf8') };
  }
  const chunks = [];
  const result = await runServiceEntrypoint({
    ...options, stdout: new Writable({ write(chunk, _encoding, callback) { chunks.push(Buffer.from(chunk)); callback(); } }),
  });
  return { ...result, serialized: Buffer.concat(chunks).toString('utf8') };
}

for (const classifier of ['resume', 'retrial', 'resume-activation', 'uninstall']) {
  for (const boundary of ['cli', 'entrypoint']) {
    test(`real lifecycle ${classifier} recovery exposes exact public success through ${boundary}`, async () => {
      const fixture = recoverySuccessFixture(classifier);
      const { session, serviceController, entries, initialEntries, head, calls } = fixture;
      const result = await publicRecovery(fixture, boundary);
      assert.equal(result.receipt.status, 'ok', canonicalJson(result.receipt));
      if (boundary === 'entrypoint') assert.equal(result.exitCode, EXIT_CODES.ok);
      assert.ok(session.writes > 0);
      assert.equal(serviceController.writes, classifier === 'uninstall' ? 1 : classifier === 'resume-activation' ? 2 : 3);
      const writes = session.writes + serviceController.writes;
      const expected = {
        status: 'ok', operation: 'recover', writes,
        receipt: { operation: 'recover', transactionId: head.transactionId, transactionFingerprint: entries.at(-1).transactionFingerprint, writes },
      };
      assert.deepEqual(result.receipt, expected);
      assert.equal(result.serialized, `${canonicalJson(expected)}\n`);
      assert.deepEqual(JSON.parse(result.serialized), expected);
      assert.deepEqual(entries.slice(0, initialEntries.length), initialEntries);
      assert.equal(entries.at(-1).phase, 'committed');
      assert.equal(entries.at(-1).substep, 'observed');
      assert.notEqual(entries.at(-1).transactionFingerprint, head.transactionFingerprint);
      for (const entry of entries.slice(initialEntries.length)) {
        assert.equal(entry.operation, head.operation);
        assert.equal(entry.serviceGeneration, head.serviceGeneration);
        assert.equal(entry.transactionId, head.transactionId);
        assert.equal(entry.transactionNonce, head.transactionNonce);
        for (const proof of ['old', 'candidate', 'transition', 'final']) assert.deepEqual(entry[proof], head[proof]);
      }
      const phases = entries.slice(initialEntries.length).map((entry) => entry.phase);
      if (classifier === 'uninstall') {
        assert.deepEqual(phases, ['tombstoned', 'resource-removed', 'references-released', 'committed']);
        assert.equal(head.final.serviceGeneration, 0);
        assert.equal(session.readTombstone().value.serviceGeneration, head.serviceGeneration);
        assert.equal(session.readTombstone().value.currentManifestFingerprint, fixture.current.manifestFingerprint);
        assert.equal(session.readTombstone().value.resourceProof, fixture.current.resourceProof);
        assert.equal(session.readManifest('current').present, false);
        assert.equal(session.readResourceProof('current').present, false);
        for (const slot of ['current', 'previous', 'provisional']) assert.equal(session.readReferences().value[slot], null);
        assert.equal(calls.includes('start-trial'), false);
        assert.equal(calls.includes('enable-final'), false);
        assert.ok(calls.indexOf('publish-tombstone') < calls.indexOf('remove-resource'));
      } else {
        assert.deepEqual(phases, [
          ...(classifier === 'retrial' ? ['trial-start-intent'] : []),
          ...(classifier === 'resume-activation' ? [] : ['trial-start-observed', 'startup-observed']),
          'activation-observed', 'committed',
        ]);
        assert.deepEqual(session.readManifest('current').value, fixture.finalManifest);
        assert.deepEqual(session.readResourceProof('current').value, fixture.finalResource);
        assert.equal(session.readReferences().value.current.serviceGeneration, head.serviceGeneration);
        assert.equal(session.readReferences().value.previous.serviceGeneration, fixture.current.serviceGeneration);
        assert.equal(calls.includes('start-trial'), classifier !== 'resume-activation');
        assert.ok(calls.indexOf('startup-gate') < calls.indexOf('arm-final'));
        assert.ok(calls.indexOf('enable-final') < calls.indexOf('publish-current'));
        assert.ok(calls.indexOf('publish-current') < calls.indexOf('committed'));
      }
      assert.equal(session.readReferences().value.serviceGeneration, head.serviceGeneration);
      assert.equal(calls.at(-1), 'session-close');
    });
  }

  for (const refusal of ['stale-transaction', 'stale-journal', 'missing-disruption']) {
    test(`real lifecycle ${classifier} recovery refuses ${refusal} before writes`, async () => {
      const fixture = recoverySuccessFixture(classifier);
      if (refusal === 'stale-transaction') fixture.request.expected.transactionId = 'tx-other';
      if (refusal === 'stale-journal') fixture.request.expected.journalFingerprint = '0'.repeat(64);
      if (refusal === 'missing-disruption') delete fixture.request.acceptServiceDisruption;
      await assert.rejects(fixture.lifecycle.recover(fixture.request), {
        code: refusal === 'missing-disruption' ? 'SERVICE_INVALID' : 'SERVICE_STALE', writes: 0,
      });
      assert.equal(fixture.session.writes, 0);
      assert.equal(fixture.serviceController.writes, 0);
      assert.deepEqual(fixture.entries, fixture.initialEntries);
      assert.deepEqual(fixture.calls, refusal === 'missing-disruption' ? [] : ['open-recovery', 'session-close']);
    });
  }
}

for (const boundary of ['cli', 'entrypoint']) {
  test(`real lifecycle uninstall stop-and-continue preserves stop without candidate replay through ${boundary}`, async () => {
    const fixture = recoverySuccessFixture('uninstall', 'stop-and-continue');
    const { session, serviceController, entries, head, calls, initialEntries } = fixture;
    const result = await publicRecovery(fixture, boundary);
    assert.equal(result.receipt.status, 'ok', canonicalJson(result.receipt));
    if (boundary === 'entrypoint') assert.equal(result.exitCode, EXIT_CODES.ok);
    assert.equal(serviceController.writes, 2);
    assert.ok(session.writes > 0);
    const writes = session.writes + serviceController.writes;
    const expected = {
      status: 'ok', operation: 'recover', writes,
      receipt: { operation: 'recover', transactionId: head.transactionId, transactionFingerprint: entries.at(-1).transactionFingerprint, writes },
    };
    assert.deepEqual(result.receipt, expected);
    assert.equal(result.serialized, `${canonicalJson(expected)}\n`);
    assert.deepEqual(entries.slice(initialEntries.length).map((entry) => entry.phase), [
      'stopping', 'quiescent', 'tombstoned', 'resource-removed', 'references-released', 'committed',
    ]);
    for (const entry of entries.slice(initialEntries.length)) {
      assert.equal(entry.operation, 'uninstall');
      assert.equal(entry.serviceGeneration, head.serviceGeneration);
      assert.equal(entry.final.serviceGeneration, 0);
    }
    assert.equal(calls.filter((call) => call === 'stop').length, 1);
    assert.ok(calls.indexOf('stop') < calls.indexOf('publish-tombstone'));
    assert.ok(calls.indexOf('publish-tombstone') < calls.indexOf('remove-resource'));
    assert.equal(calls.includes('start-trial'), false);
    assert.equal(calls.includes('arm-final'), false);
    assert.equal(calls.includes('enable-final'), false);
    assert.equal(session.readManifest('current').present, false);
    assert.equal(session.readResourceProof('current').present, false);
    for (const slot of ['current', 'previous', 'provisional']) assert.equal(session.readReferences().value[slot], null);
    assert.equal(calls.at(-1), 'session-close');
  });
}

for (const classifier of ['resume', 'uninstall']) {
  test(`real lifecycle ${classifier} recovery refuses a malformed final generation before writes`, async () => {
    const fixture = recoverySuccessFixture(classifier);
    const malformedFinalFields = {
      ...fixture.head.final,
      serviceGeneration: classifier === 'uninstall' ? fixture.head.serviceGeneration : fixture.head.serviceGeneration + 1,
    };
    delete malformedFinalFields.finalFingerprint;
    const malformedFinal = classifier === 'uninstall'
      ? { ...malformedFinalFields, finalFingerprint: canonicalJsonHash(malformedFinalFields) }
      : buildServiceFinalProof(malformedFinalFields, 'linux');
    if (classifier === 'uninstall') assert.throws(() => buildServiceFinalProof(malformedFinalFields, 'linux'));
    const malformedHeadFields = { ...fixture.head, final: malformedFinal };
    delete malformedHeadFields.transactionFingerprint;
    const malformedHead = { ...malformedHeadFields, transactionFingerprint: canonicalJsonHash(malformedHeadFields) };
    assert.throws(() => buildServiceTransaction(malformedHead));
    // Only this fault-injection case bypasses the production builder. Matching
    // fingerprints must not turn a semantically invalid journal into authority.
    fixture.entries[fixture.entries.length - 1] = malformedHead;
    fixture.request.expected.journalFingerprint = malformedHead.transactionFingerprint;
    const before = fixture.entries.slice();
    await assert.rejects(fixture.lifecycle.recover(fixture.request), { code: 'SERVICE_PENDING', writes: 0 });
    assert.equal(fixture.session.writes, 0);
    assert.equal(fixture.serviceController.writes, 0);
    assert.deepEqual(fixture.entries, before);
    assert.deepEqual(fixture.calls, ['open-recovery', 'classify', 'session-close']);
  });
}

test('recovery refuses an unknown classifier without replay or synthetic proof', async () => {
  const calls = [];
  const head = { transactionId: 'tx', transactionFingerprint: '0'.repeat(64), phase: 'trial-start-intent' };
  const session = {
    platform: 'linux', architecture: 'x64', component: 'bot', serviceKey: 'bot', writes: 0,
    readJournal: () => ({ entries: [head], head, pending: null }),
    readManifest: () => ({ present: false, value: null }),
    close: () => {},
  };
  const lifecycle = createServiceLifecycle({
    platform: 'linux', architecture: 'x64', native: {},
    store: { openRecovery: () => session },
    serviceController: { recoverTrialState: () => { calls.push('classify'); return { classification: 'unknown', phase: head.phase }; } },
  });
  const request = {
    schemaVersion: 1, target: { component: 'bot' }, roles,
    expected: { transactionId: head.transactionId, journalFingerprint: head.transactionFingerprint },
    acceptServiceDisruption: false,
  };
  await assert.rejects(lifecycle.recover(request), (error) => error.code === 'SERVICE_PENDING');
  assert.deepEqual(calls, ['classify']);
  assert.equal(session.writes, 0);
});

test('recovery refuses not-in-trial before any replay write', async () => {
  const calls = [];
  const head = { transactionId: 'tx', transactionFingerprint: '3'.repeat(64), phase: 'trial-start-intent' };
  const session = {
    platform: 'linux', architecture: 'x64', component: 'bot', serviceKey: 'bot', writes: 0,
    readJournal: () => ({ entries: [head], head, pending: null }),
    readManifest: () => ({ present: false, value: null }),
    close: () => {},
  };
  const lifecycle = createServiceLifecycle({
    platform: 'linux', architecture: 'x64', native: {},
    store: { openRecovery: () => session },
    serviceController: { recoverTrialState: () => { calls.push('classify'); return { classification: 'not-in-trial', phase: head.phase }; } },
  });
  const request = {
    schemaVersion: 1, target: { component: 'bot' }, roles,
    expected: { transactionId: head.transactionId, journalFingerprint: head.transactionFingerprint },
    acceptServiceDisruption: false,
  };
  await assert.rejects(lifecycle.recover(request), (error) => error.code === 'SERVICE_PENDING');
  assert.deepEqual(calls, ['classify']);
  assert.equal(session.writes, 0);
});

for (const refusal of ['a relative publication root', 'a missing retained candidate reference']) {
  test(`prepared recovery rejects ${refusal} before service controller construction`, async () => {
    const calls = [];
    const head = recoveryTransaction('prepared');
    const application = linuxApplicationManifest({
      manifestFingerprint: head.candidate.applicationManifestFingerprint,
      treeFingerprint: head.candidate.releaseTreeFingerprint,
      compatibilityFingerprint: head.candidate.compatibilityFingerprint,
    });
    const publication = linuxApplicationPublication(application, {
      absolutePath: refusal === 'a relative publication root' ? 'relative-release-root' : linuxLocationPath(application),
    });
    const references = refusal === 'a missing retained candidate reference'
      ? { present: false, value: null }
      : { present: true, value: buildServiceReferenceRecord({
        component: 'bot', serviceKey: 'bot', platform: 'linux', architecture: 'x64', serviceGeneration: 0,
        current: null, previous: null,
        provisional: buildServiceReferenceSlot({
          serviceGeneration: head.serviceGeneration, transactionId: head.transactionId,
          transactionNonce: head.transactionNonce, artifacts: [publication.binding],
        }, { platform: 'linux', component: 'bot' }),
      }) };
    let publicationReads = 0;
    const session = {
      platform: 'linux', architecture: 'x64', component: 'bot', serviceKey: 'bot', writes: 0,
      readJournal: () => ({ entries: [head], head: { present: true, value: head }, pending: null }),
      readManifest: () => ({ present: false, value: null }),
      readReferences: () => references,
      readRetainedDeploymentEnvelope: () => ({ manifest: application }),
      readPublicationReceipt: ({ slot, artifactKind }) => {
        assert.equal(slot, 'provisional');
        assert.equal(artifactKind, 'application');
        publicationReads += 1;
        const binding = references.value?.[slot]?.artifacts.find((artifact) => artifact.artifactKind === artifactKind);
        if (!binding) throw lifecycleStoreError('SERVICE_STALE', 'read_publication_receipt');
        assert.deepEqual(binding, publication.binding);
        return publication;
      },
      close: () => {},
    };
    const lifecycle = createServiceLifecycle({
      platform: 'linux', architecture: 'x64', native: {}, store: { openRecovery: () => session },
      serviceController: () => { calls.push('service-controller'); assert.fail('invalid publication authority must precede service controller construction'); },
    });
    const request = {
      schemaVersion: 1, target: { component: 'bot' }, roles,
      expected: { transactionId: head.transactionId, journalFingerprint: head.transactionFingerprint },
      acceptServiceDisruption: false,
    };
    await assert.rejects(lifecycle.recover(request), (error) => error.code === 'SERVICE_PENDING');
    assert.equal(publicationReads, 1);
    assert.deepEqual(calls, []);
    assert.equal(session.writes, 0);
  });
}

test('recovery refuses a named continuation when the journal head is not a complete transaction', async () => {
  const calls = [];
  const head = { transactionId: 'tx', transactionFingerprint: '1'.repeat(64), phase: 'transition-marker-intent' };
  const session = {
    platform: 'linux', architecture: 'x64', component: 'bot', serviceKey: 'bot', writes: 0,
    readJournal: () => ({ entries: [head], head, pending: null }),
    readManifest: () => ({ present: false, value: null }),
    close: () => {},
  };
  const lifecycle = createServiceLifecycle({
    platform: 'linux', architecture: 'x64', native: {},
    store: { openRecovery: () => session },
    serviceController: { recoverTrialState: () => { calls.push('classify'); return { classification: 'continue', phase: head.phase }; } },
  });
  const request = {
    schemaVersion: 1, target: { component: 'bot' }, roles,
    expected: { transactionId: head.transactionId, journalFingerprint: head.transactionFingerprint },
    acceptServiceDisruption: false,
  };
  await assert.rejects(lifecycle.recover(request), (error) => error.code === 'SERVICE_PENDING');
  assert.deepEqual(calls, ['classify']);
  assert.equal(session.writes, 0);
});

test('recovery refuses a prepared continuation without acquisition and compatibility authorities', async () => {
  const head = recoveryTransaction('prepared');
  const session = {
    platform: 'linux', architecture: 'x64', component: 'bot', serviceKey: 'bot', writes: 0,
    readJournal: () => ({ entries: [head], head: { present: true, value: head }, pending: null }),
    readManifest: () => ({ present: false, value: null }), close: () => {},
  };
  const lifecycle = createServiceLifecycle({
    platform: 'linux', architecture: 'x64', native: {}, store: { openRecovery: () => session },
    serviceController: { recoverTrialState: () => ({ classification: 'continue', phase: 'prepared' }) },
  });
  const request = {
    schemaVersion: 1, target: { component: 'bot' }, roles,
    expected: { transactionId: head.transactionId, journalFingerprint: head.transactionFingerprint },
    acceptServiceDisruption: false,
  };
  await assert.rejects(lifecycle.recover(request), (error) => error.code === 'SERVICE_PENDING');
  assert.equal(session.writes, 0);
});

test('windows status authenticates the SCM resource fingerprint, never a Linux byte hash', async () => {
  const manifestFingerprint = 'a'.repeat(64);
  const resourceProof = 'b'.repeat(64);
  const platformResourceFingerprint = 'c'.repeat(64);
  const manifest = {
    component: 'bot', serviceKey: 'bot', serviceGeneration: 1,
    manifestFingerprint, resourceProof, applicationManifestFingerprint: 'd'.repeat(64), shawlManifestFingerprint: 'e'.repeat(64),
    roles: windowsRoles, rolesFingerprint: serviceRolesFingerprint(windowsRoles, 'win32'),
  };
  const retainedApplication = windowsApplicationManifest({
    manifestFingerprint: manifest.applicationManifestFingerprint,
    archiveSha256: '7'.repeat(64),
  });
  const retainedShawl = windowsShawlManifest({
    manifestFingerprint: manifest.shawlManifestFingerprint,
  });
  const applicationPublication = windowsApplicationPublication(retainedApplication);
  const shawlPublication = windowsShawlPublication(retainedShawl);
  const serviceControllerLocks = Object.freeze({ kind: 'service controller-locks' });
  const session = {
    platform: 'win32', architecture: 'x64', component: 'bot', serviceKey: 'bot', writes: 0,
    handoffServiceControllerLocks: () => serviceControllerLocks,
    readManifest: () => ({ present: true, value: manifest }),
    readResourceProof: () => ({ present: true, value: { resourceProof, platformResourceFingerprint, rolesFingerprint: manifest.rolesFingerprint } }),
    readStartupProof: () => ({ present: false, value: null }), readManualCleanup: () => ({ present: false, value: null }),
    readJournal: () => ({ entries: [{ phase: 'committed' }], head: { present: true, value: { phase: 'committed' } }, pending: null }),
    readRetainedDeploymentEnvelope: ({ purpose }) => ({
      manifest: purpose === 'application' ? retainedApplication : retainedShawl,
    }),
    readPublicationReceipt: ({ slot, artifactKind }) => {
      assert.equal(slot, 'current');
      return artifactKind === 'application' ? applicationPublication : shawlPublication;
    },
    close: () => {},
  };
  const lifecycle = createServiceLifecycle({
    platform: 'win32', architecture: 'x64', store: { openReadOnly: () => session },
    serviceController: ({ release, publicationReceipts, locks }) => {
      assert.equal(locks, serviceControllerLocks);
      assert.equal(release.entrypointPath, applicationPublication.locations[0].absolutePath);
      assert.equal(release.entrypointSha256, applicationPublication.locations[0].fileSha256);
      assert.equal(release.supervisorPath, shawlPublication.locations[0].absolutePath);
      assert.equal(release.supervisorSha256, shawlPublication.locations[0].fileSha256);
      assert.equal(publicationReceipts.application.publication, applicationPublication);
      assert.equal(publicationReceipts.shawl.publication, shawlPublication);
      return { probe: () => ({ platformPhase: 'final', resourceFingerprint: platformResourceFingerprint, resourceDescriptor: { botUnitSha256: 'f'.repeat(64) }, service: 'stopped', activation: 'enabled', tree: 'empty' }) };
    },
  });
  const receipt = await lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles: windowsRoles });
  assert.equal(receipt.ownership, 'owned');
  assert.equal(receipt.resourceProof, resourceProof);
  const wrappedSession = {
    ...session,
    readRetainedDeploymentEnvelope: () => ({
      value: { manifest: { manifestFingerprint: manifest.applicationManifestFingerprint, entrypointPath: 'C:/ProgramData/GJC/releases/current/bot.js' } },
    }),
  };
  const wrappedLifecycle = createServiceLifecycle({
    platform: 'win32', architecture: 'x64', store: { openReadOnly: () => wrappedSession },
    serviceController: { probe: () => ({ platformPhase: 'final', resourceFingerprint: platformResourceFingerprint, resourceDescriptor: { botUnitSha256: 'f'.repeat(64) }, service: 'stopped', activation: 'enabled', tree: 'empty' }) },
  });
  await assert.rejects(
    wrappedLifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles: windowsRoles }),
    (error) => error.code === 'SERVICE_PENDING',
  );
});

for (const [name, publications] of [
  ['an entrypoint directory with another owner', { application: { directory: { owner: 'S-1-5-21-1002' } } }],
  ['an entrypoint directory on another volume', { application: { directory: { volumeSerial: '2'.repeat(16) } } }],
  ['an incomplete entrypoint directory identity', { application: { directory: { fileId: 'short' } } }],
  ['an entrypoint with another owner', { application: { file: { owner: 'S-1-5-21-1002' } } }],
  ['a Shawl directory that is not its root', { shawl: { directory: { fileId: 'f'.repeat(32) } } }],
]) {
  test(`win32 uninstall refuses ${name} before any write`, async () => {
    const { lifecycle, request, session, serviceController, calls, application } = ownedMutationFixture('win32');
    const { readPublicationReceipt } = session;
    session.readPublicationReceipt = (input) => {
      if (input.artifactKind === 'application') return windowsApplicationPublication(application, publications.application);
      return publications.shawl === undefined ? readPublicationReceipt(input)
        : windowsShawlPublication(windowsShawlManifest({ manifestFingerprint: '9'.repeat(64) }), publications.shawl);
    };
    await assert.rejects(lifecycle.uninstall(request), { code: 'SERVICE_PENDING', writes: 0 });
    assert.deepEqual([session.writes, serviceController.writes, calls.includes('probe')], [0, 0, false]);
  });
}

for (const [name, change] of [
  ['a stopped service', (probe) => { probe.service.runtime = { state: 'stopped', processId: 0 }; }],
  ['a service that is stopping', (probe) => { probe.service.runtime.state = 'stop-pending'; }],
  ['an absent service', (probe) => { probe.service = null; probe.platformPhase = 'absent'; }],
  ['another resource', (probe) => { probe.resourceFingerprint = '0'.repeat(64); }],
]) {
  test(`win32 uninstall refuses ${name} before any write`, async () => {
    const { lifecycle, request, session, serviceController, entries } = ownedMutationFixture('win32');
    const { probe } = serviceController;
    serviceController.probe = function () { const value = probe.call(this); change(value); return value; };
    await assert.rejects(lifecycle.uninstall(request), { code: 'SERVICE_STALE', writes: 0 });
    assert.deepEqual([session.writes, serviceController.writes, entries.length], [0, 0, 1]);
    assert.equal(session.readStartupProof().present, true);
  });
}

for (const primaryFails of [false, true]) {
  test(`status preserves primary failure when close fails: ${primaryFails}`, async () => {
    const fixture = readOnlyFixture();
    const primary = new Error('primary read failure');
    const cleanup = new Error('close failure');
    let closes = 0;
    if (primaryFails) fixture.session.readManifest = () => { throw primary; };
    fixture.session.close = () => { closes += 1; throw cleanup; };
    const lifecycle = createServiceLifecycle({ platform: 'linux', architecture: 'x64', store: fixture.store,
      observeLinuxAbsence: fixture.observeLinuxAbsence });
    await assert.rejects(lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles }), error => primaryFails
      ? error === primary
      : error.name === 'ServiceLifecycleError' && error.code === 'SERVICE_MANUAL_CLEANUP' && error.writes === 0);
    assert.equal(closes, 1);
    assert.equal(fixture.session.writes, 0);
  });
}

for (const value of [undefined, null, false, 0, '']) {
  for (const primaryFails of [false, true]) {
    test(`status preserves exact falsy rejection ${String(value)}, primary=${primaryFails}`, async () => {
      const fixture = readOnlyFixture();
      let closes = 0;
      if (primaryFails) fixture.session.readManifest = () => { throw value; };
      fixture.session.close = () => {
        closes += 1;
        throw primaryFails ? new Error('secondary close failure') : value;
      };
      const lifecycle = createServiceLifecycle({ platform: 'linux', architecture: 'x64', store: fixture.store,
        observeLinuxAbsence: fixture.observeLinuxAbsence });
      let rejected = false;
      await lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles }).then(
        () => assert.fail('status must reject'),
        error => {
          rejected = true;
          if (primaryFails) assert.strictEqual(error, value);
          else assert.equal(error.code, 'SERVICE_MANUAL_CLEANUP');
        },
      );
      assert.equal(rejected, true);
      assert.equal(closes, 1);
      assert.equal(fixture.session.writes, 0);
    });
  }
}

for (const failProbe of [0, 1, 2]) {
  test(`status cleanup preserves awaited probe outcome, failing probe=${failProbe}`, async () => {
    const fixture = readOnlyFixture();
    fixture.session.readJournal = () => ({ entries: [{ phase: 'committed' }], pending: null });
    const primary = new Error('asynchronous probe failure');
    const cleanup = new Error('close failure');
    let probes = 0;
    let closes = 0;
    fixture.session.close = () => { closes += 1; throw cleanup; };
    const lifecycle = createServiceLifecycle({
      platform: 'linux', architecture: 'x64', store: fixture.store,
      serviceController: { probe: async () => {
        probes += 1;
        await Promise.resolve();
        if (probes === failProbe) throw primary;
        return { platformPhase: 'absent' };
      } },
    });
    await assert.rejects(
      lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles }),
      error => failProbe ? error === primary
        : error.name === 'ServiceLifecycleError' && error.code === 'SERVICE_MANUAL_CLEANUP' && error.writes === 0,
    );
    assert.equal(probes, failProbe || 2);
    assert.equal(closes, 1);
    assert.equal(fixture.session.writes, 0);
  });
}

for (const primary of [Object.freeze(new Error('frozen /private primary')), Object.preventExtensions(new Error('nonextensible primary'))]) {
  test(`status preserves ${Object.isFrozen(primary) ? 'frozen' : 'nonextensible'} primary and retains separate bounded cleanup evidence`, async () => {
    const fixture = readOnlyFixture();
    const descriptors = Object.getOwnPropertyDescriptors(primary);
    fixture.session.readManifest = () => { throw primary; };
    fixture.session.close = () => { throw Object.freeze(new Error('secret close path')); };
    const lifecycle = createServiceLifecycle({ platform: 'linux', architecture: 'x64', store: fixture.store });
    await assert.rejects(lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles }), (error) => error === primary);
    assert.deepEqual(Object.getOwnPropertyDescriptors(primary), descriptors);
    const evidence = getServiceCleanupEvidenceInternal(lifecycle);
    assert.equal(evidence.hasPrimary, true);
    assert.equal(evidence.cleanup.attemptedUnconfirmed, 1);
    assert.deepEqual(getServiceCleanupEvidenceInternal(primary), evidence);
    assert.equal(JSON.stringify(evidence).includes('secret'), false);
    assert.equal(JSON.stringify(evidence).includes('private'), false);
  });
}

for (const primaryWrites of [0, 2]) {
  test(`CLI status includes cleanup writes without mutating frozen primary (${primaryWrites})`, async () => {
    const fixture = readOnlyFixture();
    const primary = Object.freeze(Object.assign(new Error('private primary detail'), {
      code: 'SERVICE_PENDING', writes: primaryWrites,
    }));
    const descriptors = Object.getOwnPropertyDescriptors(primary);
    fixture.session.writes = primaryWrites;
    fixture.session.readManifest = () => { throw primary; };
    fixture.session.close = () => {
      fixture.session.writes += 3;
      throw new Error('private cleanup detail');
    };
    const lifecycle = createServiceLifecycle({ platform: 'linux', architecture: 'x64', store: fixture.store });
    const receipt = await runServiceCli({
      argv: ['status'], input: canonicalJsonBytes({ schemaVersion: 1, target: { component: 'bot' }, roles }),
      platform: 'linux', architecture: 'x64', lifecycle,
    });
    assert.equal(receipt.code, 'SERVICE_PENDING');
    assert.equal(receipt.writes, primaryWrites + 3);
    assert.equal(receipt.ambiguous, true);
    assert.deepEqual(Object.getOwnPropertyDescriptors(primary), descriptors);
    assert.equal(JSON.stringify(receipt).includes('private'), false);
  });
}

test('CLI does not double count primary and operation cumulative writes', async () => {
  const fixture = readOnlyFixture();
  fixture.session.writes = 2;
  fixture.session.readManifest = () => { throw Object.freeze(Object.assign(new Error('primary'), { code: 'SERVICE_PENDING', writes: 2 })); };
  const lifecycle = createServiceLifecycle({ platform: 'linux', architecture: 'x64', store: fixture.store });
  const receipt = await runServiceCli({
    argv: ['status'], input: canonicalJsonBytes({ schemaVersion: 1, target: { component: 'bot' }, roles }),
    platform: 'linux', architecture: 'x64', lifecycle,
  });
  assert.equal(receipt.writes, 2);
});

for (const primary of [undefined, null, false, 0, '']) {
  test(`CLI retains positive cleanup write evidence with falsy primary ${String(primary)}`, async () => {
    const fixture = readOnlyFixture();
    fixture.session.readManifest = () => { throw primary; };
    fixture.session.close = () => { fixture.session.writes += 3; throw new Error('cleanup'); };
    const lifecycle = createServiceLifecycle({ platform: 'linux', architecture: 'x64', store: fixture.store });
    const receipt = await runServiceCli({
      argv: ['status'], input: canonicalJsonBytes({ schemaVersion: 1, target: { component: 'bot' }, roles }),
      platform: 'linux', architecture: 'x64', lifecycle,
    });
    assert.equal(receipt.code, 'SERVICE_INVALID');
    assert.equal(receipt.writes, 3);
    assert.equal(receipt.ambiguous, true);
  });
}

test('CLI rejects stale cleanup evidence when the next operation fails before opening', async () => {
  const fixture = readOnlyFixture();
  fixture.session.close = () => { fixture.session.writes += 3; throw new Error('cleanup'); };
  const lifecycle = createServiceLifecycle({ platform: 'linux', architecture: 'x64', store: fixture.store,
    observeLinuxAbsence: fixture.observeLinuxAbsence });
  const options = {
    argv: ['status'], input: canonicalJsonBytes({ schemaVersion: 1, target: { component: 'bot' }, roles }),
    platform: 'linux', architecture: 'x64', lifecycle,
  };
  assert.equal((await runServiceCli(options)).writes, 3);
  fixture.store.openReadOnly = () => { throw Object.assign(new Error('open failure'), { code: 'SERVICE_STALE', writes: 0 }); };
  const receipt = await runServiceCli(options);
  assert.equal(receipt.code, 'SERVICE_STALE');
  assert.equal(receipt.writes, 0);
  assert.equal(receipt.ambiguous, false);
});

for (const primary of [Object.freeze(lifecycleStoreError('SERVICE_PENDING', 'open_service_store')), undefined, null, false, 0, '']) {
  test(`store-open refusal preserves exact primary and ignores stale store cleanup (${String(primary)})`, async () => {
    const store = { openReadOnly: () => { throw primary; } };
    recordServiceCleanupOutcomeInternal(store, true, new Error('old failure'), [new Error('old cleanup')], null, 3);
    const lifecycle = createServiceLifecycle({ platform: 'linux', architecture: 'x64', store });
    await lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles }).then(
      () => assert.fail('store-open refusal must reject'),
      (error) => assert.strictEqual(error, primary),
    );
    const receipt = await runServiceCli({
      argv: ['status'], input: canonicalJsonBytes({ schemaVersion: 1, target: { component: 'bot' }, roles }),
      platform: 'linux', architecture: 'x64', lifecycle,
    });
    assert.equal(receipt.code, primary ? 'SERVICE_PENDING' : 'SERVICE_INVALID');
    assert.equal(receipt.writes, 0);
    assert.equal(receipt.ambiguous, !primary);
  });

  test(`concurrent store-open refusals isolate fresh and stale cleanup (${String(primary)})`, async () => {
    let opens = 0;
    const store = { openReadOnly: () => {
      if (opens++ === 0) recordServiceCleanupOutcomeInternal(store, true, primary, [new Error('first cleanup')], null, 3);
      throw primary;
    } };
    const lifecycle = createServiceLifecycle({ platform: 'linux', architecture: 'x64', store });
    const options = {
      argv: ['status'], input: canonicalJsonBytes({ schemaVersion: 1, target: { component: 'bot' }, roles }),
      platform: 'linux', architecture: 'x64', lifecycle,
    };
    const [first, second] = await Promise.all([runServiceCli(options), runServiceCli(options)]);
    assert.equal(first.writes, 3);
    assert.equal(first.ambiguous, true);
    assert.equal(second.code, primary ? 'SERVICE_PENDING' : 'SERVICE_INVALID');
    assert.equal(second.writes, 0);
    assert.equal(second.ambiguous, !primary);
  });
}

test('absent store ignores cleanup evidence left by an earlier acquisition', async () => {
  const fixture = readOnlyFixture({ absentStore: true });
  const store = fixture.store;
  recordServiceCleanupOutcomeInternal(store, true, new Error('old failure'), [new Error('old cleanup')], null, 3);
  const lifecycle = createServiceLifecycle({ platform: 'linux', architecture: 'x64', store,
    observeLinuxAbsence: fixture.observeLinuxAbsence });
  const receipt = await runServiceCli({
    argv: ['status'], input: canonicalJsonBytes({ schemaVersion: 1, target: { component: 'bot' }, roles }),
    platform: 'linux', architecture: 'x64', lifecycle,
  });
  assert.equal(receipt.status, 'ok');
  assert.equal(receipt.receipt.ownership, 'absent');
  assert.equal(receipt.writes, 0);
  const evidence = getServiceCleanupEvidenceInternal(lifecycle);
  assert.equal(evidence.writes, 0);
  assert.equal(evidence.cleanup, null);
});

for (const primary of [Object.freeze(Object.assign(new Error('frozen first primary'), { code: 'SERVICE_PENDING', writes: 0 })), undefined, null, false, 0, '']) {
  test(`concurrent CLI invocations isolate cleanup writes for primary ${String(primary)}`, async () => {
    const first = readOnlyFixture();
    const second = readOnlyFixture();
    first.session.readManifest = () => { throw primary; };
    first.session.close = () => { first.session.writes += 3; throw new Error('first cleanup'); };
    second.session.readManifest = () => { throw Object.assign(new Error('second primary'), { code: 'SERVICE_PENDING', writes: 0 }); };
    let opens = 0;
    const lifecycle = createServiceLifecycle({
      platform: 'linux', architecture: 'x64',
      store: { openReadOnly: () => opens++ === 0 ? first.session : second.session },
    });
    const options = {
      argv: ['status'], input: canonicalJsonBytes({ schemaVersion: 1, target: { component: 'bot' }, roles }),
      platform: 'linux', architecture: 'x64', lifecycle,
    };
    const [firstReceipt, secondReceipt] = await Promise.all([runServiceCli(options), runServiceCli(options)]);
    assert.equal(firstReceipt.writes, 3);
    assert.equal(firstReceipt.ambiguous, true);
    assert.equal(secondReceipt.code, 'SERVICE_PENDING');
    assert.equal(secondReceipt.writes, 0);
    assert.equal(secondReceipt.ambiguous, false);
  });
}

test('absent status closes once without constructing a service controller; cleanup writes refuse prepared success', async () => {
  for (const cleanupWrites of [0, 3]) {
    const fixture = readOnlyFixture();
    let closes = 0;
    fixture.session.close = () => { closes += 1; fixture.session.writes += cleanupWrites; };
    const lifecycle = createServiceLifecycle({ platform: 'linux', architecture: 'x64', store: fixture.store,
      observeLinuxAbsence: fixture.observeLinuxAbsence,
      createServiceController: () => assert.fail('absent status must not construct a service controller') });
    const pending = lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles });
    if (cleanupWrites) await assert.rejects(pending, (error) => error.code === 'SERVICE_MANUAL_CLEANUP' && error.writes === cleanupWrites);
    else assert.equal((await pending).ownership, 'absent');
    assert.equal(closes, 1);
  }
});

for (const existingLifecycleError of [false, true]) {
  test(`mutation final cleanup preserves pre-cleanup wrapper/cause/writes (existing=${existingLifecycleError})`, async () => {
    const fixture = windowsCandidateFixture(Object.freeze({ path: 'bot/src/bot.js', sha256: '6'.repeat(64), size: 42 }));
    const original = fixture.stoppedAtPlanner;
    const cause = Object.freeze(new Error('original cause'));
    if (existingLifecycleError) {
      Object.assign(original, { name: 'ServiceLifecycleError', code: 'SERVICE_PENDING', writes: 7, cause });
      Object.freeze(original);
    }
    fixture.acquisition.close = () => { fixture.calls.push('acquisition-close'); throw new Error('acquisition close'); };
    fixture.session.close = () => { fixture.calls.push('session-close'); fixture.session.writes += 4; throw new Error('session close'); };
    await assert.rejects(fixture.lifecycle.install(fixture.request), (error) => {
      assert.equal(error.name, 'ServiceLifecycleError');
      assert.equal(error.writes, existingLifecycleError ? 7 : 0);
      assert.equal(error.cause, existingLifecycleError ? cause : original);
      if (existingLifecycleError) assert.equal(error, original);
      return true;
    });
    assert.deepEqual(fixture.calls.slice(-2), ['acquisition-close', 'session-close']);
    assert.equal(fixture.session.writes, 4);
    const evidence = getServiceCleanupEvidenceInternal(fixture.lifecycle);
    assert.equal(evidence.hasPrimary, true);
    assert.equal(evidence.writes, 4);
    assert.equal(evidence.cleanup.attemptedUnconfirmed, 2);
  });
}

for (const existingLifecycleError of [false, true]) {
  test(`recovery final cleanup preserves its existing wrapper decision (existing=${existingLifecycleError})`, async () => {
    const fixture = recoverySuccessFixture('resume');
    const cause = Object.freeze(new Error('original recovery cause'));
    const original = new Error('recovery primary');
    if (existingLifecycleError) {
      Object.assign(original, { name: 'ServiceLifecycleError', code: 'SERVICE_PENDING', writes: 7, cause });
      Object.freeze(original);
    }
    let beforeCleanup;
    fixture.serviceController.startTrial = () => { beforeCleanup = fixture.session.writes + fixture.serviceController.writes; throw original; };
    fixture.session.close = () => { fixture.calls.push('session-close'); fixture.session.writes += 4; throw new Error('secondary close'); };
    await assert.rejects(fixture.lifecycle.recover(fixture.request), (error) => {
      assert.notEqual(beforeCleanup, undefined, 'reach the classified recovery edge');
      assert.equal(error.name, 'ServiceLifecycleError');
      assert.equal(error.code, 'SERVICE_PENDING');
      assert.equal(error.writes, existingLifecycleError ? 7 : beforeCleanup);
      assert.equal(error.cause, existingLifecycleError ? cause : undefined);
      if (existingLifecycleError) assert.equal(error, original);
      return true;
    });
    assert.equal(fixture.calls.at(-1), 'session-close');
    assert.equal(getServiceCleanupEvidenceInternal(fixture.lifecycle).cleanup.attemptedUnconfirmed, 1);
  });
}

const recoveryActions = [
  'stopAndQuiesce', 'publishSuppressedResource', 'startTrial',
  'runStartupGate', 'armFinalRestart', 'enableFinal', 'removeResource',
];

function forbidRecoveryContinuation(fixture) {
  const forbidden = (name) => () => {
    fixture.calls.push(`forbidden:${name}`);
    assert.fail(`unapproved recovery entered ${name}`);
  };
  for (const name of recoveryActions) fixture.serviceController[name] = forbidden(name);
  for (const name of ['readApplicationFloor', 'publishTombstone']) fixture.session[name] = forbidden(name);
}

// Model a virtual pending head: the journal reader includes it, but the
// classifier must append those exact bytes to the physical fixture journal.
function resolveRecoveryPending(fixture, result) {
  const { session, serviceController, entries, head, calls } = fixture;
  assert.equal(entries.pop(), head);
  const readJournal = session.readJournal;
  let pending = head;
  session.readJournal = () => pending === null ? readJournal() : {
    ...readJournal(), entries: [...entries, pending],
    head: { present: true, value: pending }, pending,
  };
  serviceController.recoverTrialState = () => {
    calls.push('classify');
    session.appendJournal(pending);
    pending = null;
    return result;
  };
}

const disruptiveRecoveryRoutes = [
  ['continue', 'prepared', 'compatibility'],
  ['continue', 'sequence-reserved', 'compatibility'],
  ['continue', 'release-published', 'publishSuppressedResource'],
  ['continue', 'transition-marker-intent', 'publishSuppressedResource'],
  ['continue', 'quiescent', 'publishSuppressedResource'],
  ['continue', 'resource-published', 'startTrial'],
  ['stop-and-continue', 'quiescent', 'stopAndQuiesce'],
  ['retrial', 'startup-observed', 'startTrial'],
  ['stop-and-retrial', 'trial-start-intent', 'stopAndQuiesce'],
  ['resuppress-and-retrial', 'trial-start-observed', 'stopAndQuiesce'],
  ['resume', 'trial-start-intent', 'startTrial'],
  ['resume', 'trial-start-observed', 'startTrial'],
  ['resume', 'starting', 'startTrial'],
  ['resume-activation', 'startup-observed', 'runStartupGate'],
  ['continue', 'stopping', 'stopAndQuiesce'],
  ['continue', 'quiescent', 'removeResource', 'uninstall'],
  ['continue', 'tombstoned', 'removeResource', 'uninstall'],
  ['stop-and-continue', 'stopping', 'stopAndQuiesce', 'uninstall'],
];

for (const [classification, phase, firstAction, operation] of disruptiveRecoveryRoutes) {
  for (const accepted of [false, true]) {
    test(`recovery permission ${accepted}: ${operation ?? 'update'} ${classification}/${phase} before ${firstAction}`, async () => {
      const entered = [];
      const enter = (name) => (input) => {
        entered.push({ name, input });
        throw new Error('controlled first authorized edge');
      };
      const fixture = recoverySuccessFixture(operation === 'uninstall' ? 'uninstall' : classification, classification, {
        phase, substep: phase === 'transition-marker-intent' ? 'action' : 'observed',
        lifecycleOptions: {
          compatibility: enter('compatibility'),
          createAcquisition: enter('acquisition-factory'),
        },
      });
      fixture.request.acceptServiceDisruption = accepted;
      if (accepted) {
        for (const name of recoveryActions) fixture.serviceController[name] = enter(name);
        fixture.session.readApplicationFloor = () => ({ floor: {
          committedSequence: fixture.head.candidate.releaseSequence,
          committedManifestFingerprint: fixture.head.candidate.applicationManifestFingerprint,
          committedTransactionId: fixture.head.transactionId,
          committedTransactionNonce: fixture.head.transactionNonce,
          committedTransactionFingerprint: fixture.head.transactionFingerprint,
        } });
      } else forbidRecoveryContinuation(fixture);
      await assert.rejects(fixture.lifecycle.recover(fixture.request), { code: 'SERVICE_PENDING', operation: 'recover' });
      if (accepted) {
        assert.deepEqual(entered.map(({ name }) => name), [firstAction]);
        if (firstAction === 'startTrial' || firstAction === 'stopAndQuiesce') {
          assert.deepEqual(entered[0].input, { expectedResourceFingerprint: fixture.head.transition.platformResourceFingerprint });
        }
      } else {
        assert.deepEqual(entered, []);
        assert.deepEqual(fixture.entries, fixture.initialEntries);
        assert.equal(fixture.session.writes, 0);
        assert.equal(fixture.serviceController.writes, 0);
        assert.deepEqual(fixture.calls, ['open-recovery', 'classify', 'session-close']);
      }
    });
  }
}

for (const accepted of [false, true]) {
  for (const [variant, counted] of ['pending', 'non-plain', 'conflicting', 'wrong-phase', 'not-in-trial', 'null-transaction']
    .flatMap(variant => [false, true].map(counted => [variant, counted]))) {
    test(`recovery counts normal ${variant} refusal (accepted=${accepted}, prefix=${counted})`, async () => {
      const fixture = recoverySuccessFixture('resume');
      fixture.request.acceptServiceDisruption = accepted;
      const result = variant === 'non-plain' ? null : {
        classification: variant === 'pending' ? 'pending' : variant === 'not-in-trial' ? 'not-in-trial' : 'resume',
        phase: variant === 'wrong-phase' ? 'starting' : fixture.head.phase,
        ...(variant === 'conflicting' ? { recovery: 'retrial' } : {}),
      };
      if (counted) resolveRecoveryPending(fixture, result);
      else fixture.serviceController.recoverTrialState = () => { fixture.calls.push('classify'); return result; };
      if (variant === 'null-transaction') {
        // Deliberately malformed reader view, not a native-store reachability
        // claim. The optional pending append still uses the valid original
        // record, so its counted bytes cannot authorize this forged F edge.
        const malformed = { ...fixture.head, final: {
          ...fixture.head.final, serviceGeneration: fixture.head.serviceGeneration + 1,
        } };
        const readJournal = fixture.session.readJournal;
        fixture.session.readJournal = () => {
          const journal = readJournal();
          return {
            ...journal, entries: [...journal.entries.slice(0, -1), malformed],
            head: { present: true, value: malformed }, pending: journal.pending === null ? null : malformed,
          };
        };
      }
      forbidRecoveryContinuation(fixture);
      await assert.rejects(fixture.lifecycle.recover(fixture.request), {
        code: 'SERVICE_PENDING', operation: 'recover', writes: counted ? 1 : 0,
      });
      assert.equal(fixture.session.writes, counted ? 1 : 0);
      assert.equal(fixture.serviceController.writes, 0);
      assert.equal(fixture.session.readJournal().pending, null);
      assert.deepEqual(fixture.entries, fixture.initialEntries);
      assert.deepEqual(fixture.calls, ['open-recovery', 'classify', ...(counted ? [fixture.head.phase] : []), 'session-close']);
    });
  }
  test(`recovery stale refusal precedes counted classification (accepted=${accepted})`, async () => {
    const fixture = recoverySuccessFixture('resume');
    fixture.request.acceptServiceDisruption = accepted;
    resolveRecoveryPending(fixture, { classification: 'pending', phase: fixture.head.phase });
    fixture.request.expected.journalFingerprint = '0'.repeat(64);
    await assert.rejects(fixture.lifecycle.recover(fixture.request), {
      code: 'SERVICE_STALE', operation: 'recover', writes: 0,
    });
    assert.equal(fixture.session.writes, 0);
    assert.equal(fixture.serviceController.writes, 0);
    assert.deepEqual(fixture.calls, ['open-recovery', 'session-close']);
  });
}

for (const boundary of ['cli', 'entrypoint']) {
  test(`recovery false exposes exact absorbing manual evidence through ${boundary}`, async () => {
    const fixture = recoverySuccessFixture('resume', 'manual-cleanup');
    fixture.request.acceptServiceDisruption = false;
    const classify = fixture.serviceController.recoverTrialState;
    fixture.serviceController.recoverTrialState = () => ({ ...classify(), reason: 'platform-evidence-gap' });
    let manual = { present: false, value: null };
    fixture.session.readManualCleanup = () => manual;
    fixture.session.publishManualCleanup = (value, expected) => {
      assert.equal(expected, manual);
      manual = { present: true, value };
      fixture.session.writes += 1;
      fixture.calls.push('manual-marker');
      return manual;
    };
    forbidRecoveryContinuation(fixture);
    const result = await publicRecovery(fixture, boundary);
    const expected = {
      status: 'refused', operation: 'recover', code: 'SERVICE_MANUAL_CLEANUP',
      message: 'service requires manual cleanup', writes: 1, ambiguous: false,
    };
    assert.deepEqual(result.receipt, expected);
    assert.equal(result.serialized, `${canonicalJson(expected)}\n`);
    if (boundary === 'entrypoint') assert.equal(result.exitCode, EXIT_CODES.refused);
    assert.equal(manual.present, true);
    assert.deepEqual(manual.value, buildServiceManualCleanup({
      component: 'bot', serviceKey: 'bot', platform: 'linux', architecture: 'x64',
      serviceGeneration: fixture.head.serviceGeneration, transactionId: fixture.head.transactionId,
      journalFingerprint: fixture.head.transactionFingerprint, phase: fixture.head.phase,
      reason: 'platform-evidence-gap', operatorAction: 'repair-protected-control-store',
      expectedDisposition: 'stable-old', expectedOldProofFingerprint: fixture.head.old.oldFingerprint,
      observedDisposition: 'hybrid', observedFingerprint: fixture.head.transition.platformResourceFingerprint,
      blockedUntilOperatorAction: true,
    }));
    assert.equal(fixture.session.writes, 1);
    assert.equal(fixture.serviceController.writes, 0);
    assert.deepEqual(fixture.entries, fixture.initialEntries);
    assert.deepEqual(fixture.calls, ['open-recovery', 'classify', 'probe', 'manual-marker', 'session-close']);
  });
  for (const classification of ['resume', 'pending']) {
    test(`recovery ${boundary} exposes exact counted pending evidence for ${classification}`, async () => {
      const fixture = recoverySuccessFixture('resume');
      fixture.request.acceptServiceDisruption = false;
      resolveRecoveryPending(fixture, { classification, phase: fixture.head.phase });
      forbidRecoveryContinuation(fixture);
      const result = await publicRecovery(fixture, boundary);
      const expected = {
        status: 'refused', operation: 'recover', code: 'SERVICE_PENDING',
        message: 'service recovery is pending', writes: 1, ambiguous: false,
      };
      assert.deepEqual(result.receipt, expected);
      assert.equal(result.serialized, `${canonicalJson(expected)}\n`);
      if (boundary === 'entrypoint') assert.equal(result.exitCode, EXIT_CODES.refused);
      assert.equal(fixture.session.writes, 1);
      assert.deepEqual(fixture.entries, fixture.initialEntries);
      assert.deepEqual(fixture.calls, ['open-recovery', 'classify', fixture.head.phase, 'session-close']);
    });
  }
  for (const phase of ['resource-removed', 'references-released']) {
    test(`recovery false completes only the modeled ${phase} uninstall metadata tail through ${boundary}`, async () => {
      const fixture = recoverySuccessFixture('uninstall', 'continue', { phase });
      fixture.request.acceptServiceDisruption = false;
      let startup = { present: true, value: buildServiceStartupProof({
        component: 'bot', serviceKey: 'bot', platform: 'linux', architecture: 'x64',
        serviceGeneration: fixture.current.serviceGeneration, transactionId: 'tx-owned',
        resourceProof: fixture.current.resourceProof,
        applicationManifestFingerprint: fixture.current.applicationManifestFingerprint,
        bootFingerprint: '1'.repeat(64), processEpochFingerprint: '2'.repeat(64),
        platformEvidenceFingerprint: '3'.repeat(64), applicationEvidenceFingerprint: '4'.repeat(64),
        startBoundaryMs: 10, observedAtMs: 11, expiresAtMs: 12,
        platformState: buildServicePlatformState('linux', 'trial'),
        startupEvidence: 'fresh-current-epoch', connectivityObservation: 'last-observed-connected',
      }) };
      fixture.session.readStartupProof = () => startup;
      fixture.session.removeStartupProof = (expected) => {
        assert.equal(expected, startup);
        startup = { present: false, value: null };
        fixture.session.writes += 1;
        fixture.calls.push('remove-startup');
      };
      const floor = fixture.session.readApplicationFloor;
      const tombstone = fixture.session.readTombstone();
      assert.equal(tombstone.present, true);
      forbidRecoveryContinuation(fixture);
      const result = await publicRecovery(fixture, boundary);
      assert.equal(result.receipt.status, 'ok', canonicalJson(result.receipt));
      if (boundary === 'entrypoint') assert.equal(result.exitCode, EXIT_CODES.ok);
      assert.equal(result.receipt.writes, fixture.session.writes);
      assert.equal(fixture.serviceController.writes, 0);
      assert.equal(result.serialized, `${canonicalJson(result.receipt)}\n`);
      assert.equal(fixture.entries.at(-1).phase, 'committed');
      assert.deepEqual(fixture.entries.slice(fixture.initialEntries.length).map(entry => entry.phase),
        phase === 'resource-removed' ? ['references-released', 'committed'] : ['committed']);
      assert.equal(fixture.entries.at(-1).final.serviceGeneration, 0);
      assert.equal(fixture.entries.at(-1).serviceGeneration, fixture.head.serviceGeneration);
      assert.equal(fixture.session.readReferences().value.serviceGeneration, fixture.head.serviceGeneration);
      for (const slot of ['current', 'previous', 'provisional']) assert.equal(fixture.session.readReferences().value[slot], null);
      assert.equal(fixture.session.readManifest('current').present, false);
      assert.equal(fixture.session.readResourceProof('current').present, false);
      assert.equal(fixture.session.readStartupProof().present, false);
      assert.equal(fixture.calls.filter(call => call === 'remove-startup').length, 1);
      assert.equal(fixture.session.readTombstone(), tombstone);
      assert.deepEqual(floor(), { floor: { committedSequence: 1 } });
      assert.equal(fixture.calls.some(call => call.startsWith('forbidden:')), false);
    });
  }
}

for (const classification of ['stop-and-continue', 'retrial', 'resume-activation']) {
  test(`recovery false cannot launder ${classification} through a post-removal phase`, async () => {
    const fixture = recoverySuccessFixture('uninstall', classification, { phase: 'resource-removed' });
    fixture.request.acceptServiceDisruption = false;
    forbidRecoveryContinuation(fixture);
    await assert.rejects(fixture.lifecycle.recover(fixture.request), { code: 'SERVICE_PENDING', writes: 0 });
    assert.deepEqual(fixture.entries, fixture.initialEntries);
    assert.deepEqual(fixture.calls, ['open-recovery', 'classify', 'session-close']);
  });
}

test('recovery captures false before a classifier mutates the caller request', async () => {
  const fixture = recoverySuccessFixture('resume');
  fixture.request.acceptServiceDisruption = false;
  const classify = fixture.serviceController.recoverTrialState;
  fixture.serviceController.recoverTrialState = () => {
    fixture.request.acceptServiceDisruption = true;
    return classify();
  };
  forbidRecoveryContinuation(fixture);
  await assert.rejects(fixture.lifecycle.recover(fixture.request), { code: 'SERVICE_PENDING', writes: 0 });
  assert.equal(fixture.request.acceptServiceDisruption, true);
  assert.deepEqual(fixture.calls, ['open-recovery', 'classify', 'session-close']);
});

test('recovery false counts classifier phase promotion without adopting the advanced route', async () => {
  const fixture = recoverySuccessFixture('resume', 'resume', { substep: 'action' });
  fixture.request.acceptServiceDisruption = false;
  fixture.serviceController.recoverTrialState = () => {
    fixture.calls.push('classify');
    for (const phase of ['trial-start-intent', 'trial-start-observed']) {
      const previous = fixture.entries.at(-1);
      fixture.session.appendJournal(buildServiceTransaction({
        ...previous, phase, substep: 'observed', previousJournalFingerprint: previous.transactionFingerprint,
      }));
    }
    return { classification: 'resume', phase: fixture.head.phase };
  };
  forbidRecoveryContinuation(fixture);
  await assert.rejects(fixture.lifecycle.recover(fixture.request), { code: 'SERVICE_PENDING', writes: 2 });
  assert.equal(fixture.session.writes, 2);
  assert.equal(fixture.entries.at(-1).phase, 'trial-start-observed');
  assert.deepEqual(fixture.calls, ['open-recovery', 'classify', 'trial-start-intent', 'trial-start-observed', 'session-close']);
});

for (const closeFails of [false, true]) {
  test(`recovery false counts aliased session/service controller once with cleanup failure=${closeFails}`, async () => {
    const fixture = recoverySuccessFixture('resume');
    fixture.request.acceptServiceDisruption = false;
    resolveRecoveryPending(fixture, { classification: 'resume', phase: fixture.head.phase });
    forbidRecoveryContinuation(fixture);
    Object.assign(fixture.session, fixture.serviceController);
    const lifecycle = createServiceLifecycle({
      platform: 'linux', architecture: 'x64', native: {},
      store: { openRecovery: () => fixture.session }, serviceController: fixture.session,
      observeApplication: () => assert.fail('false must not observe startup'),
    });
    let closes = 0;
    fixture.session.close = () => {
      closes += 1;
      fixture.session.writes += 3;
      if (closeFails) throw new Error('private close diagnostics');
    };
    let primary;
    await assert.rejects(lifecycle.recover(fixture.request), error => {
      primary = error;
      assert.equal(error.code, 'SERVICE_PENDING');
      assert.equal(error.writes, 1);
      return true;
    });
    assert.equal(closes, 1);
    assert.equal(fixture.session.writes, 4);
    const evidence = getServiceCleanupEvidenceInternal(lifecycle);
    assert.equal(evidence.writes, 4);
    assert.equal(evidence.hasPrimary, true);
    if (closeFails) assert.equal(evidence.cleanup.attemptedUnconfirmed, 1);
    else assert.equal(evidence.cleanup, null);
    assert.deepEqual(getServiceCleanupEvidenceInternal(primary), evidence);
    assert.equal(primary.writes, 1);
  });
}

for (const unknownWrites of [false, true]) {
  test(`status refuses prepared success when a service controller suppresses its cleanup refusal (unknown=${unknownWrites})`, async () => {
    const fixture = readOnlyFixture();
    fixture.session.readJournal = () => ({ entries: [{ phase: 'committed' }], pending: null });
    let probes = 0;
    let closes = 0;
    const serviceController = { get writes() { return calls.writes; }, probe() {
      probes += 1;
      if (probes === 1) {
        assert.throws(() => calls.withScopeSpan('probe', () => calls.invoke('open_linux_service_scope')),
          (error) => error.code === 'SERVICE_MANUAL_CLEANUP');
      }
      return { platformPhase: 'absent' };
    } };
    const calls = createServiceControllerCallsInternal({
      open_linux_service_scope() { return { handle: {}, writes: 0 }; },
      close_service_handle() { closes += 1; throw Object.assign(new Error('private close'), {
        code: 'SERVICE_IO_FAILED', writes: unknownWrites ? undefined : 0,
      }); },
    }, serviceController);
    const lifecycle = createServiceLifecycle({ platform: 'linux', architecture: 'x64', store: fixture.store, serviceController });
    await assert.rejects(lifecycle.status({ schemaVersion: 1, target: { component: 'bot' }, roles }),
      (error) => error.code === 'SERVICE_MANUAL_CLEANUP');
    assert.equal(probes, 2);
    assert.equal(closes, 1);
    const evidence = getServiceCleanupEvidenceInternal(lifecycle);
    assert.equal(evidence.hasPrimary, false);
    assert.equal(evidence.writes, unknownWrites ? null : 0);
    assert.equal(evidence.cleanup.attemptedUnconfirmed, 1);
  });
}
