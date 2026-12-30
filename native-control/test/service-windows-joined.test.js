import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { after, test } from 'node:test';
import { serviceDaemonTargetFingerprint } from '@gjc-remote/shared/service-startup-observation';
import { serviceKeyForTarget } from '@gjc-remote/shared/service-lifecycle-envelope';
import { assertReleaseTransitionCompatible } from '@gjc-remote/shared/deployment-envelope';
import { createPinnedDeploymentInstallation } from '../test-fixtures/pinned-deployment-installation.mjs';
import { buildSignedRelease, modeledOfflineNative } from '../test-fixtures/service-release-model.mjs';
import { FakeServiceNative, nativeError, windowsRoles as roles } from '../test-fixtures/service-store-model.mjs';
import { botConfiguration, daemonConfiguration, FakeWindowsNative, hex } from '../test-fixtures/service-windows-model.mjs';

// The real Windows host, production composition, lifecycle, store, acquisition,
// controller and startup observer over one in-memory host. No SCM, service, file
// or account is touched, so this is not Windows host evidence. Only the
// compatibility observer is a double: the real one refuses other platforms.
const installation = await createPinnedDeploymentInstallation({ keyIds: ['deployment-test'], includeBotHost: true });
after(() => installation.dispose());
const [{ createWindowsHostOperationFactory }, { productionLifecycle }, { createWindowsServiceController },
  { createServiceStartupObserver }, { default: dotenv }] = await Promise.all([
  installation.importSource('service-windows-host.js'), installation.importSource('service-entrypoint-runtime.js'),
  installation.importSource('service-windows.js'), installation.importSource('service-startup-observer.js'), import('dotenv'),
]);
const build = (options) => buildSignedRelease(installation, { platform: 'win32', shawlSequence: 1, windowsBootstrap: true, ...options });
const release = build({ applicationSequence: 1 });
// Another native build, which its own signature has to prove.
const two = build({ applicationSequence: 2, additionalPayloadEntries: 1, nativeBuild: '-2' });
// The next release brings another Shawl manifest for the same executable.
const three = build({ applicationSequence: 3, shawlSequence: 2, additionalPayloadEntries: 2 });

const SERVICES = {
  // The shipped example must pass the configuration check. A real bot still needs its values.
  bot: { target: { component: 'bot' }, configuration: botConfiguration,
    env: readFileSync(new URL('../../bot/.env.example', import.meta.url), 'utf8') },
  daemon: { target: { component: 'daemon', hostId: 'joined-host' }, configuration: daemonConfiguration,
    env: 'BOT_WS_URL=ws://127.0.0.1:7711\nHOST_ID=joined-host\n' },
};
const SCM_WRITES = ['create_win32_service_disabled', 'protect_win32_service', 'set_win32_service_start_type',
  'configure_win32_service_launch', 'set_win32_service_marker',
  'set_win32_service_failure_actions', 'set_win32_service_failure_actions_flag', 'start_win32_service',
  'stop_win32_service', 'delete_win32_service', 'terminate_win32_service_tree'];
const STORE_WRITES = ['publish_service_file_atomic', 'remove_service_object_exact'];

function createHost(component, store = new FakeServiceNative('win32')) {
  const { target, configuration, env } = SERVICES[component];
  const serviceKey = serviceKeyForTarget(target);
  const scm = new FakeWindowsNative({ principals: roles, component, serviceKey, configuration });
  if (component === 'daemon') scm.targetFingerprint = serviceDaemonTargetFingerprint({ botWsUrl: 'ws://127.0.0.1:7711', hostId: 'joined-host' });
  // The application starts after the wrapper reports running and ends after it.
  scm.child = { delay: 1, lingers: 1 };
  // The wrapper reports a stop only some queries after it has taken the request.
  scm.lateStop = 3;
  scm.strict = true;
  const host = { component, target, configuration, serviceKey, store, scm, env, release, steps: [], refuse: null, now: 1_000_000 };
  const external = new Set();
  const identity = (fileId) => ({ profile: 'config', kind: 'win32-service-object-v1', volumeSerial: '0123456789abcdef',
    fileId: fileId.repeat(32), attributes: 32, owner: 'S-1-5-18', securitySha256: hex('e') });
  host.native = () => {
    const offline = modeledOfflineNative(host.release, { chunkBytes: 1 << 20 });
    const guard = (owner, name) => [name, (...args) => {
      host.steps.push(STORE_WRITES.includes(name) ? `${name}:${args[1]}` : name);
      if (host.refuse?.(host.steps.at(-1)) === true) throw nativeError('SERVICE_IO_FAILED', name);
      return owner[name](...args);
    }];
    return Object.freeze({
      ...scm.facade, ...store.facade,
      ...Object.fromEntries(SCM_WRITES.map((name) => guard(scm.facade, name))),
      ...Object.fromEntries(STORE_WRITES.map((name) => guard(store.facade, name))),
      open_service_artifact_source: offline.native.open_service_artifact_source,
      read_service_artifact_chunk: (handle, ...args) => (offline.handles.has(handle) ? offline.native : store.facade)
        .read_service_artifact_chunk(handle, ...args),
      open_service_external_root(absolutePath, profile) {
        const handle = { absolutePath };
        external.add(handle);
        return { handle, profile, absolutePath, rootIdentity: identity('a'), absence: null, writes: 0 };
      },
      read_service_external_object: (handle, leaf) => ({ kind: 'file', identity: identity(leaf === '.env' ? 'c' : 'd'), absence: null,
        bytes: Buffer.from(leaf === '.env' ? host.env : ''), entries: null, writes: 0 }),
      read_file_facts_no_follow: () => ({ kind: 'win32-file-v1', volumeSerial: '0123456789abcdef', fileId: 'f'.repeat(32), size: 10,
        sha256: hex('b'), attributes: 32, owner: 'S-1-5-18', securitySha256: hex('e') }),
      close_service_handle(handle) {
        if (external.delete(handle)) return undefined;
        if (offline.handles.has(handle)) return offline.native.close_service_handle(handle);
        return (handle?.observer === undefined ? store : scm).facade.close_service_handle(handle);
      },
    });
  };
  return host;
}

async function run(host, operation, request) {
  const native = host.native();
  const create = createWindowsHostOperationFactory({
    createNative: () => native,
    createServiceController: createWindowsServiceController,
    createCompatibilityObserver: ({ candidate, component }) => ({
      assertFirstInstall: async () => ({ compatible: true }),
      // The real comparison of the two manifests, without the observation of the host.
      assertUpdate: async ({ current }) => assertReleaseTransitionCompatible({ current, candidate, predecessor: current, component,
        observedRetainedFormats: Object.fromEntries(candidate.compatibility.roles[component].domains.map(({ domain }) => [domain, []])),
        sdkExternalStateContractFingerprint: candidate.compatibility.roles[component].sdkExternalStateContractFingerprint ?? null }),
    }),
    readAuthorityScope: () => ({ scopeFingerprint: hex('4'), sdkProfileRoot: host.component === 'daemon' ? 'C:\\ProgramData\\GJC\\daemon-profile' : null }),
    createStartupObserver: createServiceStartupObserver,
    parseDotenv: (bytes) => dotenv.parse(bytes),
    clock: () => host.now, sleep: async (ms) => { host.now += ms; host.scm.tick += ms; },
  });
  const composition = create();
  const context = { operation, request, platform: 'win32', architecture: 'x64' };
  try {
    if (operation !== 'status') await composition.effectiveConfigPreflight(context);
    return await productionLifecycle({ options: composition.lifecycleOptions(context), ...context })[operation](request);
  } finally { composition.close(); }
}

function records(host) {
  const session = installation.store.createServiceStore({ native: host.store.facade, roles, target: host.target,
    platform: 'win32', architecture: 'x64' }).openReadOnly();
  try {
    const { entries } = session.readJournal();
    return { entries, head: `${entries.at(-1)?.phase}/${entries.at(-1)?.substep}`, manifest: session.readManifest('current'),
      startup: session.readStartupProof(), boundary: session.readTrialBoundary(), references: session.readReferences(),
      tombstone: session.readTombstone(), manual: session.readManualCleanup(),
      floors: { applicationSequenceFloor: session.readApplicationFloor().floor.committedSequence,
        shawlSequenceFloor: session.readShawlFloor().floor.committedSequence } };
  } finally { session.close(); }
}

const base = (host) => ({ schemaVersion: 1, target: host.target, roles });
const install = (host, floors = { applicationSequenceFloor: 0, shawlSequenceFloor: 0 }, item = release) => run(host, 'install', { ...base(host),
  configuration: host.configuration, source: item.source, expected: { serviceGeneration: 0, resourceProof: null, ...floors } });
const status = (host) => run(host, 'status', base(host));
function uninstall(host) {
  const { manifest: { value }, floors } = records(host);
  return run(host, 'uninstall', { ...base(host), acceptServiceDisruption: true, expected: { serviceGeneration: value.serviceGeneration,
    resourceProof: value.resourceProof, currentManifestFingerprint: value.manifestFingerprint, ...floors } });
}
const expectedNow = (host) => {
  const { manifest: { value }, floors } = records(host);
  return { serviceGeneration: value.serviceGeneration, resourceProof: value.resourceProof, currentManifestFingerprint: value.manifestFingerprint, ...floors };
};
function update(host, next) {
  host.release = next;
  return run(host, 'update', { ...base(host), source: next.source, acceptServiceDisruption: true, expected: expectedNow(host) });
}
function rollback(host) {
  const predecessorManifestFingerprint = records(host).references.value.previous.artifacts
    .find(({ artifactKind }) => artifactKind === 'application').manifestFingerprint;
  return run(host, 'rollback', { ...base(host), acceptServiceDisruption: true, expected: { ...expectedNow(host), predecessorManifestFingerprint } });
}
async function installedHost(component = 'bot') {
  const host = createHost(component);
  await install(host);
  host.steps.length = 0;
  return host;
}
async function refusal(promise) {
  try { await promise; } catch (error) { return error; }
  return assert.fail('expected a refusal');
}

for (const component of ['bot', 'daemon']) {
  test(`Windows ${component} install, status and uninstall complete through the real host, store and controller`, async () => {
    const host = createHost(component);
    let atStart = null;
    host.refuse = (step) => {
      if (step === 'start_win32_service') {
        atStart = JSON.parse(host.store.namespace('reference').entries.get(`${host.serviceKey}.json`).bytes.toString('utf8'));
      }
      return false;
    };
    const receipt = await install(host);
    assert.equal(receipt.serviceGeneration, 1);
    assert.equal(host.scm.service.startType, 'auto');
    const installed = records(host);
    assert.equal(installed.head, 'committed/observed');
    assert.deepEqual([installed.startup.present, installed.boundary.present, installed.manual.present], [true, true, false]);
    // The boundary carries the fingerprint of the .env, not of the configuration.
    assert.notEqual(installed.boundary.value.effectiveConfigFingerprint, installed.manifest.value.configurationFingerprint);
    // The release was protected before the start, and exactly that slot became current.
    assert.equal(atStart.current, null);
    assert.deepEqual(atStart.provisional.artifacts.map((item) => item.artifactKind), ['application', 'shawl']);
    assert.deepEqual(installed.references.value.current, atStart.provisional);

    const live = await status(host);
    assert.deepEqual([live.ownership, live.service, live.recovery, live.writes], ['owned', 'running', 'clean', 0]);
    assert.notEqual(live.startupEvidence, 'invalidated');

    const removed = await uninstall(host);
    assert.equal(removed.serviceGeneration, 2);
    assert.equal(host.scm.service, null);
    const absent = records(host);
    assert.equal(absent.head, 'committed/observed');
    assert.deepEqual([absent.manifest.present, absent.startup.present, absent.boundary.present, absent.tombstone.present, absent.manual.present],
      [false, false, false, true, false]);
    const gone = await status(host);
    assert.deepEqual([gone.ownership, gone.service, gone.recovery, gone.writes], ['absent', 'missing', 'clean', 0]);

    host.steps.length = 0;
    const again = await refusal(install(host));
    assert.deepEqual([again.code, again.writes, host.steps], ['SERVICE_TOMBSTONED', 0, []]);
  });
}

test('Windows install does not start a service whose release reference was refused', async () => {
  const host = createHost('bot');
  host.refuse = (step) => step === 'publish_service_file_atomic:bot.json';
  const error = await refusal(install(host));
  assert.equal(error.code, 'SERVICE_IO_FAILED');
  assert.equal(host.steps.includes('start_win32_service'), false);
  assert.equal(host.scm.process, null);
  assert.equal(records(host).head, 'resource-published/observed');
});

test('Windows uninstall refuses a stopped service before any write', async () => {
  const host = await installedHost();
  host.scm.process = null;
  host.scm.service.runtime = { ...host.scm.service.runtime, state: 'stopped', processId: 0 };
  const before = records(host).entries.length;
  const error = await refusal(uninstall(host));
  assert.deepEqual([error.code, error.writes, host.steps], ['SERVICE_STALE', 0, []]);
  const left = records(host);
  assert.deepEqual([left.entries.length, left.startup.present, left.boundary.present, left.manual.present], [before, true, true, false]);
});

test('Windows uninstall refuses a service whose configuration was changed before any write', async () => {
  const host = await installedHost();
  host.scm.service.startType = 'demand';
  const before = records(host).entries.length;
  const error = await refusal(uninstall(host));
  assert.deepEqual([error.code, error.ambiguous, error.writes, host.steps], ['SERVICE_MANUAL_CLEANUP', true, 0, []]);
  const left = records(host);
  assert.deepEqual([left.entries.length, left.startup.present, left.boundary.present, left.manual.present], [before, true, true, false]);
  assert.notEqual(host.scm.process, null);
});

test('Windows status and uninstall accept a changed .env, which only the next start refuses', async () => {
  const host = await installedHost();
  host.env = 'DISCORD_TOKEN=changed\n';
  assert.equal((await status(host)).ownership, 'owned');
  await uninstall(host);
  assert.equal(host.scm.service, null);
});

// Both records are removed while the installation is still the latest transaction.
for (const [name, step, startup] of [
  ['startup proof', 'remove_service_object_exact:startup.json', true],
  ['trial boundary', 'remove_service_object_exact:trial-boundary.json', false],
]) {
  test(`Windows uninstall can be repeated after its ${name} could not be removed`, async () => {
    const host = await installedHost();
    host.refuse = (current) => current === step;
    const error = await refusal(uninstall(host));
    assert.deepEqual([error.code, error.ambiguous === true], ['SERVICE_IO_FAILED', false]);
    const left = records(host);
    assert.deepEqual([left.head, left.startup.present, left.boundary.present, left.manual.present], ['committed/observed', startup, true, false]);
    assert.notEqual(host.scm.process, null);
    host.refuse = null;
    await uninstall(host);
    assert.equal(records(host).tombstone.present, true);
  });
}

for (const [step, head] of [
  ['stop_win32_service', 'stopping/action'],
  ['publish_service_file_atomic:current.json', 'tombstoned/intent'],
  ['delete_win32_service', 'tombstoned/action'],
  ['remove_service_object_exact:current.json', 'references-released/observed'],
]) {
  test(`Windows uninstall leaves a readable store when ${step} is refused`, async () => {
    const host = await installedHost();
    host.refuse = (current) => current === step;
    await refusal(uninstall(host));
    assert.equal(records(host).head, head);
  });
}

const fingerprint = (item) => installation.provenance.verifyPinnedDeploymentProvenance({ purpose: 'application',
  manifestBytes: item.files.get(item.paths.applicationManifestPath), signatureBytes: item.files.get(item.paths.applicationSignaturePath),
  platform: 'win32', architecture: 'x64' }).manifest.manifestFingerprint;
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const slots = ({ references: { value } }) => ['current', 'previous', 'provisional'].map((slot) =>
  value[slot]?.artifacts.find(({ artifactKind }) => artifactKind === 'application').manifestFingerprint ?? null);
const serviceSteps = (host) => host.steps.filter((step) => SCM_WRITES.includes(step));
const configured = (host) => serviceSteps(host).filter((step) => !['stop_win32_service', 'terminate_win32_service_tree'].includes(step));

// Each operation takes many seconds here, so only the bot runs the long chain.
for (const [component, title, chain] of [
  ['bot', 'is updated twice, rolled back, updated again and removed',
    [['update', two, release, 2], ['update', three, two, 3], ['rollback', two, three, 4], ['update', three, two, 5]]],
  ['daemon', 'is updated, rolled back and removed', [['update', three, release, 2], ['rollback', release, three, 3]]],
]) {
  test(`Windows ${component} ${title}`, async () => {
    const host = await installedHost(component);
    for (const [operation, item, previous, generation] of chain) {
      const name = `${operation} ${generation}`;
      const before = host.scm.process.pid;
      host.steps.length = 0;
      await (operation === 'update' ? update(host, item) : rollback(host));
      const left = records(host);
      assert.deepEqual([left.head, left.manifest.value.serviceGeneration, left.startup.present, left.boundary.present, left.manual.present],
        ['committed/observed', generation, true, true, false], name);
      assert.deepEqual(slots(left), [fingerprint(item), fingerprint(previous), null], name);
      assert.equal(host.scm.service.description, `gjc-remote:v1:${fingerprint(item)}`, name);
      assert.deepEqual([host.scm.service.startType, host.scm.service.failurePolicy], ['auto', 'restart-3x-10s'], name);
      assert.ok(host.scm.process.pid > before, name);
      // The old service is stopped once, and nothing of it is changed before.
      const changes = serviceSteps(host);
      assert.deepEqual([changes[0], changes.filter((step) => step === 'stop_win32_service').length], ['stop_win32_service', 1], name);
      const live = await status(host);
      assert.deepEqual([live.ownership, live.service, live.recovery, live.serviceGeneration], ['owned', 'running', 'clean', generation], name);
    }
    await uninstall(host);
    assert.equal(host.scm.service, null);
    assert.deepEqual([(await status(host)).ownership, records(host).tombstone.present], ['absent', true]);
  });
}

// Every refusal leaves the store and the running service as they were.
async function assertUntouched(host, action, code, ambiguous = false) {
  const before = records(host);
  const pid = host.scm.process?.pid;
  host.steps.length = 0;
  const error = await refusal(action());
  assert.deepEqual([error.code, error.writes, error.ambiguous === true, host.steps], [code, 0, ambiguous, []]);
  const after = records(host);
  assert.deepEqual([after.entries.length, after.startup.present, after.boundary.present, slots(after), after.manual.present],
    [before.entries.length, true, true, slots(before), false]);
  assert.equal(host.scm.process?.pid, pid);
}

for (const operation of ['update', 'rollback']) {
  const act = (host) => (operation === 'update' ? update(host, two) : rollback(host));
  const ready = async () => { const host = await installedHost(); if (operation === 'rollback') await update(host, two); return host; };
  test(`Windows ${operation} does not stop a service that is stopped or whose .env has changed, also on the way`, async () => {
    const host = await ready();
    const { env } = host;
    host.env = 'DISCORD_TOKEN=changed\n';
    await assertUntouched(host, () => act(host), 'SERVICE_STALE');
    host.env = env;
    const { process, service: { runtime } } = host.scm;
    host.scm.process = null;
    host.scm.service.runtime = { ...runtime, state: 'stopped', processId: 0 };
    await assertUntouched(host, () => act(host), 'SERVICE_STALE');
    host.scm.process = process;
    host.scm.service.runtime = runtime;

    const { pid } = process;
    host.steps.length = 0;
    host.refuse = (step) => { if (/entry-\d+\.json$/.test(step)) host.env = 'DISCORD_TOKEN=changed\n'; return false; };
    const error = await refusal(act(host));
    assert.equal(error.code, 'SERVICE_STALE');
    assert.deepEqual([host.scm.process.pid, serviceSteps(host)], [pid, []]);
    assert.equal(records(host).head, 'transition-marker-intent/observed');
  });

  // An update has to terminate the wrapper. In the rollback the wrapper ends without reporting it.
  test(`Windows ${operation} ends after a forced stop and keeps the old configuration`, async () => {
    const host = await ready();
    const { description, binaryPath } = host.scm.service;
    if (operation === 'update') host.scm.lateStop = Number.POSITIVE_INFINITY;
    else host.scm.stopExitCode = 1067;
    host.steps.length = 0;
    const error = await refusal(act(host));
    assert.equal(error.code, 'SERVICE_PENDING');
    assert.equal(host.steps.includes('terminate_win32_service_tree'), operation === 'update');
    assert.deepEqual(configured(host), []);
    assert.deepEqual([host.scm.service.description, host.scm.service.binaryPath, host.scm.service.startType], [description, binaryPath, 'auto']);
    assert.equal(records(host).head, 'quiescent/observed');
  });
}

test('Windows update refuses a wrong release or Shawl number before any write', async () => {
  const host = await installedHost();
  await update(host, two);
  await update(host, three);
  await assertUntouched(host, () => update(host, two), 'RELEASE_SEQUENCE_NOT_ADVANCING');
  await assertUntouched(host, () => update(host, build({ applicationSequence: 4, additionalPayloadEntries: 3 })), 'RELEASE_SEQUENCE_DOWNGRADE');
  await rollback(host);
  // Release 3 again, but with a supervisor manifest that its slot does not name.
  await assertUntouched(host, () => update(host, build({ applicationSequence: 3, shawlSequence: 3, additionalPayloadEntries: 2 })), 'SERVICE_SCOPE_MISMATCH');
});

test('Windows update and rollback refuse an installed release whose native files were changed', async () => {
  const host = await installedHost();
  const damaged = async (item, path, action) => {
    let node = host.store.roots.get('releases').node.entries.get(sha256(item.archiveBytes));
    for (const name of path.split('/')) node = node.entries.get(name);
    const { bytes, facts } = node;
    node.bytes = Buffer.from(bytes);
    node.bytes[0] ^= 1;
    node.facts = { ...facts, sha256: sha256(node.bytes) };
    await assertUntouched(host, action, 'SERVICE_MANUAL_CLEANUP', true);
    Object.assign(node, { bytes, facts });
  };
  const release1 = 'native-control/build/Release';
  for (const path of [`${release1}/native_control.node`, `${release1}/native-control.manifest.json.sig`,
    'native-control/package.json', 'native-control/release-keys/trusted.json',
    // The service itself loads this copy.
    `node_modules/@gjc-remote/${release1}/native_control.node`]) {
    await damaged(release, path, () => update(host, two));
  }
  await update(host, two);
  await damaged(release, `${release1}/native_control.node`, () => rollback(host));
});

test('the second Windows service of a host uses the published release and supervisor again', async () => {
  const bot = await installedHost('bot');
  const daemon = createHost('daemon', bot.store);
  const published = () => ['releases', 'shawl'].map((kind) => [...bot.store.roots.get(kind).node.entries.values()].map(({ identity }) => identity.fileId));
  const before = published();
  await install(daemon, records(bot).floors);
  assert.deepEqual(published(), before);
  assert.equal(records(daemon).head, 'committed/observed');
});

test('a second Windows service with a lower or reused release or Shawl number is refused before any write', async () => {
  const bot = await installedHost('bot');
  await update(bot, three);
  const four = { applicationSequence: 4, additionalPayloadEntries: 3 };
  for (const [item, code] of [
    [release, 'RELEASE_SEQUENCE_DOWNGRADE'], [build(four), 'RELEASE_SEQUENCE_DOWNGRADE'],
    [build({ applicationSequence: 3, shawlSequence: 2, additionalPayloadEntries: 4 }), 'RELEASE_SEQUENCE_CONFLICT'],
    [build({ ...four, shawlSequence: 2, shawlBuild: '-2' }), 'RELEASE_SEQUENCE_CONFLICT'],
  ]) {
    const daemon = createHost('daemon', bot.store);
    daemon.release = item;
    // The first call creates the empty directories of this service.
    for (const attempt of [1, 2]) {
      daemon.steps.length = 0;
      const error = await refusal(install(daemon, records(bot).floors, item));
      assert.equal(error.code, code);
      assert.deepEqual([daemon.steps, attempt === 2 ? error.writes : 0], [[], 0]);
    }
    assert.equal(records(daemon).entries.length, 0);
    assert.equal(daemon.scm.service, null);
  }
});
