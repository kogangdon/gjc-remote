// Private, post-admission composition inside the trusted bootstrap isolate.
// This code consumes an issuer-bound generation; it cannot qualify the public
// executable, the first seed, or the lifetime of their loader dependencies.
import { isMainThread } from 'node:worker_threads';
import { serviceKeyForTarget, serviceRolesFingerprint } from '@gjc-remote/shared/service-lifecycle-envelope';
import { parseServiceRequest, ERROR_MESSAGES } from './service-cli.js';
import { loadCommittedControllerInventoryInternal } from './service-controller-inventory.js';
import { prepareInstalledStatusImageSetInternal } from './service-status-native-provenance.js';
import { runStatusActorOperationInternal } from './service-status-actor-operation.js';
import { spawnStatusCommandHostInternal, spawnStatusWorkerInternal } from './service-status-host-launch.js';
import { serviceStatusNativePolicyBinding } from './service-status-native-policy-binding.js';
import * as statusSlot from './service-linux-status-installation.js';

function refusal(code, writes, ambiguous) {
  return { status: 'refused', operation: 'status', code, message: ERROR_MESSAGES[code], writes, ambiguous };
}

function check(admitted, code) {
  if (!admitted) throw Object.assign(new Error('status preparation refused'), { code });
}

function checkpoint(budget) {
  const state = budget.checkpoint();
  check(state.admitted === true, 'SERVICE_ABORTED');
  return state;
}

// Called only after canonical request validation, with private structured-cloned
// data (not JS getters) from the already admitted main process. No UID, path,
// key or executable selected by that request is used as an authority source.
export async function executeBoundStatusInternal({ input, nonce, generation, target, binding, seed, budget }) {
  const correlation = { nonce, generation, target };
  let images = null;
  let actorsEntered = false;
  const closePreparation = () => {
    const checked = images.close(); // idempotent result, each native owner closed once
    return Object.freeze({ cleanupConfirmed: checked.explicitlyClosed, retirementConfirmed: checked.explicitlyClosed });
  };
  try {
    check(!isMainThread && process.platform === 'linux' && binding.generation === generation &&
      typeof generation === 'string' && generation.length === 64 && !/[^0-9a-f]/.test(generation) &&
      typeof nonce === 'string' && nonce.length === 32 && !/[^0-9a-f]/.test(nonce) &&
      target.platform === 'linux' && target.architecture === process.arch, 'SERVICE_INVALID');
    const { deadlineNs } = checkpoint(budget);
    const request = parseServiceRequest(input, 'status', target);
    check(target.component === request.target.component && target.serviceKey === serviceKeyForTarget(request.target), 'SERVICE_INVALID');
    check(serviceRolesFingerprint(request.roles, 'linux') === serviceRolesFingerprint(binding.roles, 'linux'), 'SERVICE_ACCESS_DENIED');
    const uid = Number(binding.roles.management.value.slice(4));
    const gid = binding.managementGid;
    check(Number.isSafeInteger(uid) && uid > 0 && uid <= 0x7fffffff && Number.isSafeInteger(gid) && gid > 0 && gid <= 0x7fffffff &&
      process.getuid() === process.geteuid() && process.getgid() === process.getegid() &&
      (process.getuid() === 0 || (process.getuid() === uid && process.getgid() === gid && process.getgroups().every((g) => g === gid))), 'SERVICE_ACCESS_DENIED');
    const inventory = await loadCommittedControllerInventoryInternal(binding.inventoryWrapperSha256);
    const objects = new Map(inventory.objects.map((entry) => [entry.id, entry]));
    const commit = (id) => { const { byteLength, sha256 } = objects.get(id); return { byteLength, sha256 }; };
    const systemctlSha256 = objects.get(inventory.actors.command).sha256;
    checkpoint(budget);
    images = await prepareInstalledStatusImageSetInternal(seed, budget, {
      architecture: process.arch, host: commit(inventory.actors.host), bridge: commit(inventory.bridge),
      canonicalAddon: commit(inventory.nativeAddon.addon), privatePolicy: binding.privatePolicy,
      canonicalPolicy: binding.canonicalPolicy,
    });
    checkpoint(budget);
    // A V2 status installation must supply both sides of the manager
    // bracket. Never fall back to stock status if the private slot is inert.
    const actorBudget = serviceStatusNativePolicyBinding === 'g004-controller'
      ? statusSlot.bracketRunningStatus(budget, target, binding) : budget;
    actorsEntered = true;
    const outcome = await runStatusActorOperationInternal({ input, target, nonce: Buffer.from(nonce, 'hex'), budget: actorBudget,
      spawnHost: () => spawnStatusCommandHostInternal({ hostImageFd: images.host.descriptor(),
        uid, gid, nonce, deadlineNs, systemctlSha256, target: request.target }),
      spawnWorker: () => spawnStatusWorkerInternal({ bridgeFd: images.bridge.descriptor(), addonFd: images.canonicalAddon.descriptor(), nonce }),
      closePreparation,
    });
    const closed = outcome.preparation;
    const host = outcome.host;
    return { ...correlation, receipt: outcome.receipt, writes: outcome.writes, decision: budget.decision(),
      cleanupConfirmed: outcome.cleanupConfirmed && closed.cleanupConfirmed,
      retirementConfirmed: outcome.retirementConfirmed && closed.retirementConfirmed,
      commands: { forwarded: host?.commandsForwarded ?? 0, settled: host?.commandsSettled ?? 0,
        succeeded: host?.commandsSucceeded ?? 0, canceled: host?.commandsCanceled ?? 0,
        nativeUnknown: host?.nativeUnknown ?? !outcome.cleanupConfirmed } };
  } catch (error) {
    let clean = !actorsEntered && error?.cleanupUncertain !== true;
    if (images !== null) {
      try { if (!closePreparation().cleanupConfirmed) clean = false; } catch { clean = false; }
    }
    const prior = budget.decision();
    const aborted = prior.state === 'stopped' && ['CALLER_ABORT', 'H_SIGNAL', 'SIGINT', 'SIGTERM', 'DEADLINE'].includes(prior.reason);
    const code = aborted ? 'SERVICE_ABORTED' : ['SERVICE_INVALID', 'SERVICE_ACCESS_DENIED'].includes(error?.code) ? error.code : 'SERVICE_IO_FAILED';
    budget.stop('PROTOCOL');
    return { ...correlation, receipt: actorsEntered ? null : refusal(code, 0, !clean), decision: budget.decision(),
      writes: { state: actorsEntered ? 'unknown' : 'confirmed', count: 0 }, cleanupConfirmed: clean, retirementConfirmed: clean,
      commands: { forwarded: 0, settled: 0, succeeded: 0, canceled: 0, nativeUnknown: actorsEntered } };
  }
}
