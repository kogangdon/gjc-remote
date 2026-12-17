import { randomBytes } from 'node:crypto';
import { serviceKeyForTarget, serviceRolesFingerprint } from '@gjc-remote/shared/service-lifecycle-envelope';
import { ERROR_MESSAGES, REQUEST_LIMITS, parseServiceRequest } from './service-cli.js';
import { readBoundedStdin } from './service-entrypoint-runtime.js';
import { createStatusOperationBudget } from './service-status-budget.js';
import { runServiceStatusThreadOperation } from './service-status-thread-operation.js';
import { finalizeLinuxStatusInternal } from './service-linux-status-result.js';

function refused(code, exitCode = 1, ambiguous = false) {
  return { receipt: { status: 'refused', operation: 'status', code, message: ERROR_MESSAGES[code], writes: 0, ambiguous }, exitCode };
}
function interrupted(decision, ambiguous = false) {
  const reason = decision.reason;
  if (!['SIGINT', 'SIGTERM', 'CALLER_ABORT', 'H_SIGNAL', 'DEADLINE'].includes(reason)) {
    return refused('SERVICE_IO_FAILED', 1, ambiguous);
  }
  return refused('SERVICE_ABORTED', reason === 'SIGINT' ? 130 : reason === 'SIGTERM' ? 143 : 1, ambiguous);
}

// Not an admission API or a public injection seam. The external issuer must
// have admitted this exact Node/bin, credentials, seed and generation through
// the complete operation lifetime. The ordinary CLI must not call this solely
// because a profile file exists. The caller retains the borrowed stdin guard
// through serialization/delivery of this single returned envelope.
export async function computeQualifiedLinuxStatusInternal({ binding, seed, stdin, signal, processSignal, inputGuard }) {
  if (process.platform !== 'linux' || !['x64', 'arm64'].includes(process.arch)) return refused('SERVICE_UNSUPPORTED');
  if (process.getuid() !== process.geteuid() || process.getgid() !== process.getegid() ||
      (process.getuid() !== 0 && (binding.roles.management.value !== `uid:${process.getuid()}` ||
      binding.managementGid !== process.getgid() || process.getgroups().some((g) => g !== binding.managementGid)))) {
    return refused('SERVICE_ACCESS_DENIED');
  }
  const owner = createStatusOperationBudget({ clock: seed.monotonicNs, signal });
  let budget;
  let entered = false;
  let finalized = false;
  let knownWrites = 0;
  // `processSignal`, when supplied by the installed frontend, is the existing
  // CLI's OS-only controller. Never infer a POSIX signal from a generic abort.
  const onProcessSignal = () => budget?.stop(['SIGINT', 'SIGTERM'].includes(processSignal.reason)
    ? processSignal.reason : 'CALLER_ABORT');
  const detachSignals = () => {
    processSignal?.removeEventListener('abort', onProcessSignal);
    return true;
  };
  try {
    processSignal?.addEventListener('abort', onProcessSignal, { once: true });
    budget = owner.claim(); // t0 immediately before the sole bounded public read.
    if (processSignal?.aborted) onProcessSignal();
    let input;
    try { input = await readBoundedStdin(stdin, REQUEST_LIMITS.maxBytes, budget.signal); }
    catch { return budget.signal.aborted ? interrupted(budget.decision()) : refused('SERVICE_IO_FAILED'); }
    if (inputGuard.failed) return refused('SERVICE_IO_FAILED');
    if (input.isTTY || input.tooLarge) return refused('SERVICE_INVALID', 64);
    let request;
    try { request = parseServiceRequest(input.bytes, 'status', { platform: 'linux', architecture: process.arch }); }
    catch { return refused('SERVICE_INVALID', 64); }
    if (serviceRolesFingerprint(request.roles, 'linux') !== serviceRolesFingerprint(binding.roles, 'linux')) return refused('SERVICE_ACCESS_DENIED');
    const target = { component: request.target.component, serviceKey: serviceKeyForTarget(request.target), platform: 'linux', architecture: process.arch };
    const generation = binding.generation, nonce = randomBytes(16).toString('hex');
    if (!budget.checkpoint().admitted) return interrupted(budget.decision());
    entered = true;
    const { evidence, terminal, writes } = await runServiceStatusThreadOperation({ budget, requestBytes: input.bytes, nonce, generation, target, binding });
    knownWrites = writes.count;
    if (evidence.startState === 'not-sent') {
      const uncertain = !evidence.portClosed || !evidence.stdoutRetired || !evidence.stderrRetired || !evidence.listenersRetired;
      return interrupted(budget.decision(), uncertain);
    }
    finalized = true;
    return finalizeLinuxStatusInternal({ owner, budget, outer: evidence, terminal, nonce, generation, target,
      knownWrites, retireSignalListener: detachSignals });
  } catch {
    // After ownership entered, an exceptional missing terminal cannot certify
    // zero writes. Distinguish its lower bound from a confirmed clean zero.
    const result = refused('SERVICE_IO_FAILED', 1, entered);
    result.receipt.writes = knownWrites;
    return result;
  } finally {
    if (!finalized) {
      let retired = false;
      try { retired = detachSignals(); } catch { /* Do not retry listener removal. */ }
      try { owner.dispose(); } catch { retired = false; }
      if (!retired) {
        const result = refused('SERVICE_IO_FAILED', 1, true);
        result.receipt.writes = knownWrites;
        return result;
      }
    }
  }
}
