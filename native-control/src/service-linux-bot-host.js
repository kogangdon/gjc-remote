import { createLinuxBotAcquisitionInternal } from './service-acquisition.js';
import { createServiceLifecycle } from './service-lifecycle.js';
import { createLinuxBotReadinessObserver } from './service-linux-bot-readiness.js';
import { createLinuxBotInterruptedResource } from './service-linux-bot-recovery.js';
import { observeLinuxServiceAbsence } from './service-linux-status.js';
import { createLinuxBotServiceController } from './service-linux.js';
import { createServiceStore, observeServiceCleanupOutcomeInternal } from './service-store.js';

const OPERATIONS = Object.freeze(['install', 'status', 'uninstall', 'recover']);

const validCount = (value) => Number.isSafeInteger(value) && value >= 0;

function refusal(code, operation, writes = 0, ambiguous = false) {
  return Object.assign(new Error('Linux bot service host refused'), { code, operation, writes, ambiguous });
}

/**
 * One bot install, status, uninstall or recover over the common lifecycle, the protected
 * store and the systemd 255 bot controller. Recover finishes an interrupted uninstall
 * and withdraws an interrupted first install.
 * No authority has a default here: a missing one must never fall back to the real host.
 * Only an install needs `preflight`. `clock` and `sleep` may be omitted.
 */
export function createLinuxBotHost({ operation, native, invoke, preflight, clock, sleep } = {}) {
  if (!OPERATIONS.includes(operation) || native === null || typeof native !== 'object' ||
      typeof invoke !== 'function' || (operation === 'install' && typeof preflight !== 'function')) {
    throw refusal('SERVICE_UNSUPPORTED', operation);
  }
  let used = false;
  return Object.freeze({ async [operation](request) {
    if (used || request?.target?.component !== 'bot') throw refusal('SERVICE_INVALID', operation);
    // An online source would open its own network transport.
    if (operation === 'install' && request.source?.kind !== 'offline') throw refusal('SERVICE_UNSUPPORTED', operation);
    used = true;
    const { roles, target } = request;
    // The publication takes many minutes, so the same check runs again directly
    // before the start.
    let recheck = null;
    if (operation === 'install') {
      try { recheck = await preflight({ native, request }); }
      catch (error) { throw refusal(typeof error?.code === 'string' ? error.code : 'SERVICE_IO_FAILED', operation); }
      if (typeof recheck !== 'function') throw refusal('SERVICE_UNSUPPORTED', operation);
    }
    const command = recheck === null ? invoke : (argv) => {
      if (argv[1] === 'start') recheck();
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
      store: createServiceStore({ native, roles, target, platform: 'linux', architecture: 'x64' }),
      createServiceController: controllerFor,
      ...(operation === 'status' ? {
        observeLinuxAbsence: ({ component, serviceKey }) => observeLinuxServiceAbsence({ invoke, component, serviceKey }),
      } : {}),
      ...(operation === 'recover' ? {
        interruptedResource({ session, transaction }) {
          refuseSiblings(session);
          return createLinuxBotInterruptedResource({
            native, invoke, locks: session.handoffServiceControllerLocks(), roles, transaction, sleep,
          });
        },
      } : {}),
      ...(operation === 'install' ? {
        acquisition: ({ session, native: sourceNative, source }) =>
          createLinuxBotAcquisitionInternal({ session, native: sourceNative, source }),
        planResource: ({ session, release }) => controllerFor({
          session, locks: session.handoffServiceControllerLocks(), request,
        }).planFirstInstallResource(release),
        compatibility: async () => recheck(),
        observeApplication: createLinuxBotReadinessObserver({ invoke, configuration: request.configuration, clock }),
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
    const uncertain = counts.length === 0 || (evidence === null ? result !== null
      : !validCount(evidence.writes) || evidence.cleanup?.blockedUnattempted > 0 ||
        evidence.cleanup?.attemptedUnconfirmed > 0);
    if (failure !== null) {
      throw refusal(typeof failure?.code === 'string' ? failure.code : 'SERVICE_IO_FAILED', operation, writes,
        uncertain || failure?.ambiguous === true);
    }
    if (uncertain) throw refusal('SERVICE_MANUAL_CLEANUP', operation, writes, true);
    return Object.freeze({ ...result, writes });
  } });
}
