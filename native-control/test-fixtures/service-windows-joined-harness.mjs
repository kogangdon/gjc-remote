import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { deserialize, serialize } from 'node:v8';
import { serviceDaemonTargetFingerprint } from '@gjc-remote/shared/service-startup-observation';
import { serviceKeyForTarget } from '@gjc-remote/shared/service-lifecycle-envelope';
import { assertReleaseTransitionCompatible } from '@gjc-remote/shared/deployment-envelope';
import { createPinnedDeploymentInstallation } from './pinned-deployment-installation.mjs';
import { buildSignedRelease, modeledOfflineNative } from './service-release-model.mjs';
import { FakeServiceNative, nativeError, windowsRoles as roles } from './service-store-model.mjs';
import { botConfiguration, daemonConfiguration, FakeWindowsNative, hex } from './service-windows-model.mjs';

// The real Windows host, production composition, lifecycle, store, acquisition,
// controller and startup observer over one in-memory host. No SCM, service, file
// or account is touched, so this is not Windows host evidence. Only the
// compatibility observer is a double: the real one refuses other platforms.
export const installation = await createPinnedDeploymentInstallation({ keyIds: ['deployment-test'], includeBotHost: true });
const [{ createWindowsHostOperationFactory }, { productionLifecycle }, { createWindowsServiceController },
  { createServiceStartupObserver }, { default: dotenv }] = await Promise.all([
  installation.importSource('service-windows-host.js'), installation.importSource('service-entrypoint-runtime.js'),
  installation.importSource('service-windows.js'), installation.importSource('service-startup-observer.js'), import('dotenv'),
]);
export const build = (options) => buildSignedRelease(installation, { platform: 'win32', shawlSequence: 1, windowsBootstrap: true, ...options });
export const release = build({ applicationSequence: 1 });
// Another native build, which its own signature has to prove.
export const two = build({ applicationSequence: 2, additionalPayloadEntries: 1, nativeBuild: '-2' });
// The next release brings another Shawl manifest for the same executable.
export const three = build({ applicationSequence: 3, shawlSequence: 2, additionalPayloadEntries: 2 });

const SERVICES = {
  // The shipped example must pass the configuration check. A real bot still needs its values.
  bot: { target: { component: 'bot' }, configuration: botConfiguration,
    env: readFileSync(new URL('../../bot/.env.example', import.meta.url), 'utf8') },
  daemon: { target: { component: 'daemon', hostId: 'joined-host' }, configuration: daemonConfiguration,
    env: 'BOT_WS_URL=ws://127.0.0.1:7711\nHOST_ID=joined-host\n' },
};
export const SCM_WRITES = ['create_win32_service_disabled', 'protect_win32_service', 'set_win32_service_start_type',
  'configure_win32_service_launch', 'set_win32_service_marker',
  'set_win32_service_failure_actions', 'set_win32_service_failure_actions_flag', 'start_win32_service',
  'stop_win32_service', 'delete_win32_service', 'terminate_win32_service_tree'];
const STORE_WRITES = ['publish_service_file_atomic', 'remove_service_object_exact'];

export function createHost(component, store = new FakeServiceNative('win32')) {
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

export async function run(host, operation, request) {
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
    // As the command does it: status and recover have no preflight.
    if (!['status', 'recover'].includes(operation)) await composition.effectiveConfigPreflight(context);
    return await productionLifecycle({ options: composition.lifecycleOptions(context), ...context })[operation](request);
  } finally { composition.close(); }
}

export function records(host) {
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

export const base = (host) => ({ schemaVersion: 1, target: host.target, roles });
export const install = (host, floors = { applicationSequenceFloor: 0, shawlSequenceFloor: 0 }, item = release) => run(host, 'install', { ...base(host),
  configuration: host.configuration, source: item.source, expected: { serviceGeneration: 0, resourceProof: null, ...floors } });
export const status = (host) => run(host, 'status', base(host));
export function uninstall(host) {
  const { manifest: { value }, floors } = records(host);
  return run(host, 'uninstall', { ...base(host), acceptServiceDisruption: true, expected: { serviceGeneration: value.serviceGeneration,
    resourceProof: value.resourceProof, currentManifestFingerprint: value.manifestFingerprint, ...floors } });
}
export const expectedNow = (host) => {
  const { manifest: { value }, floors } = records(host);
  return { serviceGeneration: value.serviceGeneration, resourceProof: value.resourceProof, currentManifestFingerprint: value.manifestFingerprint, ...floors };
};
export function update(host, next) {
  host.release = next;
  return run(host, 'update', { ...base(host), source: next.source, acceptServiceDisruption: true, expected: expectedNow(host) });
}
export function rollback(host) {
  const predecessorManifestFingerprint = records(host).references.value.previous.artifacts
    .find(({ artifactKind }) => artifactKind === 'application').manifestFingerprint;
  return run(host, 'rollback', { ...base(host), acceptServiceDisruption: true, expected: { ...expectedNow(host), predecessorManifestFingerprint } });
}
export async function installedHost(component = 'bot') {
  const host = createHost(component);
  await install(host);
  host.steps.length = 0;
  return host;
}
export async function refusal(promise) {
  try { await promise; } catch (error) { return error; }
  return assert.fail('expected a refusal');
}
export const fingerprint = (item) => installation.provenance.verifyPinnedDeploymentProvenance({ purpose: 'application',
  manifestBytes: item.files.get(item.paths.applicationManifestPath), signatureBytes: item.files.get(item.paths.applicationSignaturePath),
  platform: 'win32', architecture: 'x64' }).manifest.manifestFingerprint;
export const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
export const slots = ({ references: { value } }) => ['current', 'previous', 'provisional'].map((slot) =>
  value?.[slot]?.artifacts.find(({ artifactKind }) => artifactKind === 'application').manifestFingerprint ?? null);
export const serviceSteps = (host) => host.steps.filter((step) => SCM_WRITES.includes(step));

const STORE_STATE = ['roots', 'locks', 'identityCounter', 'factCounter', 'totalWrites'];
const SCM_STATE = ['boot', 'service', 'process', 'nextPid', 'tick', 'logs', 'cursors', 'launch', 'childProcess', 'childOpens',
  'lateStopActive', 'lateStopLeft'];
/** Everything that stays when the controller process ends. */
export const save = (host) => serialize({ component: host.component, now: host.now,
  store: Object.fromEntries(STORE_STATE.map((key) => [key, host.store[key]])),
  scm: Object.fromEntries(SCM_STATE.map((key) => [key, host.scm[key]])) });
/** The same host in a new controller process. `item` is the release that it is given. */
export function load(state, item = release) {
  const saved = deserialize(state);
  const host = createHost(saved.component);
  for (const key of STORE_STATE) host.store[key] = saved.store[key];
  for (const key of SCM_STATE) host.scm[key] = saved.scm[key];
  // Recovery opens no log observer, so the application appears by the reads of the process tree.
  host.scm.child = { delay: 1, lingers: 1, trees: 2 };
  host.now = saved.now;
  host.release = item;
  return host;
}
export const next = (host, item = host.release) => load(save(host), item);
export function recover(host, change = {}) {
  const { transactionId, transactionFingerprint } = records(host).entries.at(-1);
  return run(host, 'recover', { ...base(host), acceptServiceDisruption: true,
    expected: { transactionId, journalFingerprint: transactionFingerprint }, ...change });
}
