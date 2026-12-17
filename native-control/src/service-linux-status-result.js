import { canonicalServiceReceipt, ERROR_MESSAGES } from './service-cli.js';

const TARGET_FIELDS = ['component', 'serviceKey', 'architecture', 'platform'];
const ABORT_REASONS = new Set(['SIGINT', 'SIGTERM', 'CALLER_ABORT', 'H_SIGNAL', 'DEADLINE']);
const count = (value) => Number.isSafeInteger(value) && value >= 0 ? value : 0;

// Main-isolate finalizer. `outer` comes from the local Worker owner; only its
// validated terminal is bootstrap evidence. Never use a terminal as evidence of
// port closure, actual Worker exit or local listener/callback retirement.
export function finalizeLinuxStatusInternal({ owner, budget, outer, terminal, nonce, generation, target, knownWrites = 0,
  retireSignalListener }) {
  let decision;
  try { decision = budget.decision(); } catch { decision = { state: 'unknown' }; }
  let disposed = false;
  let signalRetired = false;
  try { signalRetired = retireSignalListener() === true; } catch { /* Guard retirement is uncertain. */ }
  try { owner.dispose(); disposed = true; } catch { /* Retirement cannot be confirmed. */ }
  const correlated = outer.startState === 'possibly-sent' && terminal != null && terminal.nonce === nonce &&
    terminal.generation === generation && TARGET_FIELDS.every((key) => terminal.target?.[key] === target[key]);
  const bound = correlated && outer.terminalValid === true;
  // An otherwise valid first refusal and its lower bound survive a later
  // transport error. A duplicate/failed terminal can never authorize success.
  const candidate = correlated ? terminal.receipt : null;
  let receipt = null;
  if (candidate?.operation === 'status') {
    try { canonicalServiceReceipt(candidate); receipt = candidate; } catch { /* Not a public receipt. */ }
  }
  const writes = Math.max(count(knownWrites), correlated ? count(terminal.writes?.count) : 0, count(receipt?.writes));
  const observed = disposed && signalRetired && bound && outer.startState === 'possibly-sent' && outer.workerExitCode === 0 &&
    outer.portClosed === true && outer.stdoutRetired === true && outer.stderrRetired === true &&
    outer.listenersRetired === true && outer.transportFailed === false && terminal.cleanupConfirmed === true &&
    terminal.retirementConfirmed === true && terminal.commands?.nativeUnknown === false &&
    (decision.state === 'sealed' || decision.state === 'stopped') && terminal.decision?.state === decision.state &&
    terminal.decision?.reason === decision.reason;
  const noActors = observed && owner.stoppedBeforeActors === true && receipt?.status === 'refused' &&
    terminal.writes?.state === 'confirmed' && terminal.writes.count === 0 && writes === 0 &&
    ['forwarded', 'settled', 'succeeded', 'canceled'].every((key) => terminal.commands?.[key] === 0);
  let measured = false;
  if (observed && !noActors) {
    try { owner.retire(); measured = owner.observeFinalClock().state === 'observed'; } catch { /* Do not retry final measurement. */ }
  }
  const confirmedWrites = bound && terminal.writes?.state === 'confirmed' && terminal.writes.count === writes && receipt?.writes === writes;
  if (observed && measured && confirmedWrites && writes === 0 && decision.state === 'sealed' && receipt?.status === 'ok' &&
      TARGET_FIELDS.every((key) => receipt.receipt[key] === target[key]) && terminal.commands?.forwarded === 2 &&
      terminal.commands.settled === 2 && terminal.commands.succeeded === 2 && terminal.commands.canceled === 0 &&
      terminal.commands.nativeUnknown === false) {
    return { receipt, exitCode: 0 };
  }
  const aborted = decision.state === 'stopped' && ABORT_REASONS.has(decision.reason);
  const code = receipt?.status === 'refused' ? receipt.code : aborted ? 'SERVICE_ABORTED' : 'SERVICE_IO_FAILED';
  const ambiguous = receipt?.status !== 'refused' || receipt.ambiguous || writes > 0 || !confirmedWrites || !(measured || noActors);
  return { receipt: { status: 'refused', operation: 'status', code, writes, ambiguous,
    message: ERROR_MESSAGES[code] ?? ERROR_MESSAGES.SERVICE_FAILED },
    exitCode: code === 'SERVICE_ABORTED' && aborted && decision.reason === 'SIGINT' ? 130 :
      code === 'SERVICE_ABORTED' && aborted && decision.reason === 'SIGTERM' ? 143 : code === 'SERVICE_INVALID' ? 64 : 1 };
}
