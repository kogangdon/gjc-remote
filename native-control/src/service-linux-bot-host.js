import { createLinuxBotAcquisitionInternal } from './service-acquisition.js';
import { createServiceLifecycle } from './service-lifecycle.js';
import { createLinuxBotReadinessObserver } from './service-linux-bot-readiness.js';
import { createLinuxBotInterruptedResource } from './service-linux-bot-recovery.js';
import { observeLinuxServiceAbsence } from './service-linux-status.js';
import { createLinuxBotServiceController, loadLinuxServiceTemplates, renderLinuxBotUnit } from './service-linux.js';
import { createServiceStore, observeServiceCleanupOutcomeInternal } from './service-store.js';
import { canonicalJson } from '@gjc-remote/shared/strict-json';

const STARTING = Object.freeze(['install', 'update', 'rollback']);
const OPERATIONS = Object.freeze([...STARTING, 'status', 'uninstall', 'recover']);

const validCount = (value) => Number.isSafeInteger(value) && value >= 0;

function refusal(code, operation, writes = 0, ambiguous = false) {
  return Object.assign(new Error('Linux bot service host refused'), { code, operation, writes, ambiguous });
}

// Whether a handle may still be open, or the number of writes is unknown.
const unsettled = (evidence) => !validCount(evidence.writes) || evidence.cleanup?.blockedUnattempted > 0 ||
  evidence.cleanup?.attemptedUnconfirmed > 0;

// A failed update must be able to bring the old unit back, byte for byte. That is not
// possible if it was made from another unit template.
function checkInstalledUnit({ session, controller, old, configuration, operation }) {
  if (canonicalJson(session.readManifest('current').value.configuration) !== canonicalJson(configuration)) {
    throw refusal('SERVICE_STALE', operation);
  }
  const { manifest } = session.readRetainedDeploymentEnvelope({ purpose: 'application', manifestFingerprint: old.applicationManifestFingerprint });
  const { locations } = session.readPublicationReceipt({ slot: 'current', artifactKind: 'application' });
  const location = locations.find(({ publishedPath }) => publishedPath === manifest.entrypoints.bot);
  const { final } = controller.planFirstInstallResource({ manifest, applicationManifestFingerprint: manifest.manifestFingerprint,
    entrypointPath: location?.absolutePath, entrypointSha256: location?.fileSha256 });
  if (final.resourceFingerprint !== session.readResourceProof('current').value.platformResourceFingerprint) {
    throw refusal('SERVICE_UNSUPPORTED', operation);
  }
}

// What the recovery of an update or rollback needs of the old release and of the new one.
// The protected records name both, and the directory of the old one is opened again.
function previousRelease({ session, transaction: { old, candidate } }) {
  const { configuration } = session.readManifest('current').value;
  const envelope = ({ applicationManifestFingerprint }) => session.readRetainedDeploymentEnvelope({
    purpose: 'application', manifestFingerprint: applicationManifestFingerprint }).manifest;
  const { entrypoints } = envelope(old);
  const { locations } = session.readPublicationReceipt({ slot: 'current', artifactKind: 'application' });
  const entrypointPath = locations.find(({ publishedPath }) => publishedPath === entrypoints.bot)?.absolutePath;
  return Object.freeze({
    unit: () => renderLinuxBotUnit(loadLinuxServiceTemplates(), { configuration, entrypointPath, restart: 'on-failure',
      releaseFingerprint: old.applicationManifestFingerprint }),
    launches() {
      const manifest = envelope(candidate);
      return [entrypointPath, `/opt/gjc-remote/releases/${manifest.archive.sha256}/${manifest.entrypoints.bot}`]
        .map((path) => [configuration.runtimePath, path]);
    },
  });
}

/**
 * One bot operation over the common lifecycle, the protected store and the systemd 255
 * bot controller. Recover finishes an interrupted uninstall, withdraws an interrupted
 * first install, and brings the old bot back after an interrupted update or rollback.
 * No authority has a default here: a missing one must never fall back to the real host.
 * Only an operation that starts a bot needs `preflight`. `clock` and `sleep` may be omitted.
 */
export function createLinuxBotHost({ operation, native, invoke, preflight, clock, sleep } = {}) {
  if (!OPERATIONS.includes(operation) || native === null || typeof native !== 'object' ||
      typeof invoke !== 'function' || (STARTING.includes(operation) && typeof preflight !== 'function')) {
    throw refusal('SERVICE_UNSUPPORTED', operation);
  }
  let used = false;
  return Object.freeze({ async [operation](request) {
    if (used || request?.target?.component !== 'bot') throw refusal('SERVICE_INVALID', operation);
    // An online source would open its own network transport.
    if (['install', 'update'].includes(operation) && request.source?.kind !== 'offline') throw refusal('SERVICE_UNSUPPORTED', operation);
    used = true;
    const { roles, target } = request;
    const starting = STARTING.includes(operation);
    const replacing = starting && operation !== 'install';
    const openStore = () => createServiceStore({ native, roles, target, platform: 'linux', architecture: 'x64' });
    // An update and a rollback keep the installed configuration. It is compared again
    // under the lock.
    const installedConfiguration = () => {
      const store = openStore();
      let configuration;
      let first = null; // A failed close must not hide why the read was refused.
      const reading = observeServiceCleanupOutcomeInternal(store, () => {
        const session = store.openReadOnly();
        try { configuration = session?.readManifest('current').value?.configuration; } catch (error) {
          first = error;
          throw error;
        } finally { session?.close(); }
      });
      try { reading.run(); } catch (error) {
        const cause = first ?? error;
        const evidence = reading.evidence();
        throw refusal(typeof cause?.code === 'string' ? cause.code : 'SERVICE_IO_FAILED', operation, 0,
          cause?.ambiguous === true || (evidence !== null && unsettled(evidence)));
      }
      if (configuration === undefined) throw refusal('SERVICE_STALE', operation);
      return configuration;
    };
    const configuration = replacing ? installedConfiguration() : request.configuration;
    // The publication takes many minutes, so the same check runs again directly
    // before the start, and before an old bot is stopped.
    let recheck = null;
    if (starting) {
      try { recheck = await preflight({ native, request: { ...request, configuration }, running: replacing }); }
      catch (error) { throw refusal(typeof error?.code === 'string' ? error.code : 'SERVICE_IO_FAILED', operation); }
      if (typeof recheck !== 'function') throw refusal('SERVICE_UNSUPPORTED', operation);
    }
    const command = recheck === null ? invoke : (argv) => {
      if (argv[1] === 'start' || argv[1] === 'stop') recheck();
      return invoke(argv);
    };
    // A committed daemon on the same host is another live unit to preserve
    // across the reload. This host has not been composed for it.
    const refuseSiblings = (session) => {
      if (session.readSiblingReferences().length !== 0) throw refusal('SERVICE_UNSUPPORTED', operation);
    };
    const controllerFor = ({ session, locks, request: { configuration } }) => {
      refuseSiblings(session);
      return createLinuxBotServiceController({
        native, session, locks, invoke: command, roles, configuration, clock, sleep, templates: undefined,
      });
    };
    const lifecycle = createServiceLifecycle({
      platform: 'linux', architecture: 'x64', native, clock,
      store: openStore(),
      createServiceController: controllerFor,
      ...(operation === 'status' ? {
        observeLinuxAbsence: ({ component, serviceKey }) => observeLinuxServiceAbsence({ invoke, component, serviceKey }),
      } : {}),
      ...(operation === 'recover' ? {
        interruptedResource({ session, transaction, finishing }) {
          refuseSiblings(session);
          return createLinuxBotInterruptedResource({
            native, invoke, locks: session.handoffServiceControllerLocks(), roles, transaction, sleep,
            previous: ['update', 'rollback'].includes(transaction.operation) && !finishing ? previousRelease({ session, transaction }) : null,
          });
        },
      } : {}),
      ...(starting ? {
        acquisition: ({ session, native: sourceNative, source }) =>
          createLinuxBotAcquisitionInternal({ session, native: sourceNative, source }),
        planResource({ session, release, old }) {
          const controller = controllerFor({ session, locks: session.handoffServiceControllerLocks(), request: { configuration } });
          if (replacing) {
            recheck();
            checkInstalledUnit({ session, controller, old, configuration, operation });
          }
          return controller.planFirstInstallResource(release);
        },
        compatibility: async () => recheck(),
        observeApplication: createLinuxBotReadinessObserver({ invoke, configuration, clock }),
      } : {}),
    });
    const observation = observeServiceCleanupOutcomeInternal(lifecycle, () => lifecycle[operation](request));
    let result = null;
    let failure = null;
    try { result = await observation.run(); } catch (error) { failure = error; }
    // The CLI looks for cleanup evidence on this facade, not on the lifecycle.
    const evidence = observation.evidence();
    const counts = [(result ?? failure)?.writes, evidence?.writes].filter(validCount);
    const writes = Math.max(0, ...counts);
    const uncertain = counts.length === 0 || (evidence === null ? result !== null : unsettled(evidence));
    if (failure !== null) {
      throw refusal(typeof failure?.code === 'string' ? failure.code : 'SERVICE_IO_FAILED', operation, writes,
        uncertain || failure?.ambiguous === true);
    }
    if (uncertain) throw refusal('SERVICE_MANUAL_CLEANUP', operation, writes, true);
    return Object.freeze({ ...result, writes });
  } });
}
