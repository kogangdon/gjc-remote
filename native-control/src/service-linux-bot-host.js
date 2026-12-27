import { createLinuxBotAcquisitionInternal } from './service-acquisition.js';
import { createServiceLifecycle } from './service-lifecycle.js';
import { createLinuxBotServiceController } from './service-linux.js';
import { createServiceStore, observeServiceCleanupOutcomeInternal } from './service-store.js';

const OPERATIONS = Object.freeze(['install', 'uninstall']);
const AUTHORITIES = Object.freeze(['invoke', 'compatibility', 'observeApplication']);

const validCount = (value) => Number.isSafeInteger(value) && value >= 0;

function refusal(code, operation, writes = 0, ambiguous = false) {
  return Object.assign(new Error('Linux bot service host refused'), { code, operation, writes, ambiguous });
}

/**
 * One bot install or uninstall over the common lifecycle, the protected store
 * and the systemd 255 bot controller. No authority has a default here: a
 * missing one must never fall back to the real host. `clock` and `sleep` may be
 * omitted.
 */
export function createLinuxBotHost({
  operation, native, invoke, compatibility, observeApplication, clock, sleep,
} = {}) {
  const authorities = { invoke, compatibility, observeApplication };
  if (!OPERATIONS.includes(operation) || native === null || typeof native !== 'object' ||
      AUTHORITIES.some((name) => typeof authorities[name] !== 'function')) {
    throw refusal('SERVICE_UNSUPPORTED', operation);
  }
  let used = false;
  return Object.freeze({ async [operation](request) {
    if (used || request?.target?.component !== 'bot') throw refusal('SERVICE_INVALID', operation);
    // An online source would open its own network transport.
    if (operation === 'install' && request.source?.kind !== 'offline') throw refusal('SERVICE_UNSUPPORTED', operation);
    used = true;
    const { roles, target } = request;
    const controllerFor = ({ session, locks, request: { configuration } }) => {
      // A committed daemon on the same host is another live unit to preserve
      // across the reload. This host has not been composed for it.
      if (session.readSiblingReferences().length !== 0) throw refusal('SERVICE_UNSUPPORTED', operation);
      return createLinuxBotServiceController({
        native, session, locks, invoke, roles, configuration, clock, sleep, templates: undefined,
      });
    };
    const lifecycle = createServiceLifecycle({
      platform: 'linux', architecture: 'x64', native, clock,
      store: createServiceStore({ native, roles, target, platform: 'linux', architecture: 'x64' }),
      createServiceController: controllerFor,
      acquisition: ({ session, native: sourceNative, source }) =>
        createLinuxBotAcquisitionInternal({ session, native: sourceNative, source }),
      planResource: ({ session, release }) => controllerFor({
        session, locks: session.handoffServiceControllerLocks(), request,
      }).planFirstInstallResource(release),
      compatibility, observeApplication,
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
