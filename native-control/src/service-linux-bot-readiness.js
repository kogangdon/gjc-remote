import {
  createServiceStartupObservationReducer, linuxBotStartupBinding,
} from '@gjc-remote/shared/service-startup-observation';
import { LINUX_BOT_JOURNAL_LIMITS, linuxBotMessagesArgv, parseLinuxBotMessages } from './service-linux.js';

// The startup receipt is valid for 60 seconds from the start boundary. The rest is
// for the activation, which still writes store records after the bot is ready.
export const LINUX_BOT_READY_WITHIN_MS = 50_000;
const PAGES_PER_ROUND = LINUX_BOT_JOURNAL_LIMITS.records / LINUX_BOT_JOURNAL_LIMITS.messagePage;

function refuse(code) {
  throw Object.assign(new Error('Linux bot readiness was not observed'), {
    code, operation: 'observe_bot_readiness', writes: 0, ambiguous: false,
  });
}

/**
 * Reads the structured events of exactly the trial process from the journal. The bot
 * is ready when its latest event reports the listener, the Discord session and every
 * configured host. Returns null while it is not. One observer serves one trial.
 */
export function createLinuxBotReadinessObserver({ invoke, configuration, clock = () => Date.now() }) {
  let progress = null;
  return async (trial) => {
    progress ??= {
      cursor: trial.preStartCursor,
      reducer: createServiceStartupObservationReducer({
        binding: linuxBotStartupBinding({ invocationId: trial.invocationId, pid: trial.mainPid }),
        expectedState: {
          expectedHostSetFingerprint: configuration.expectedHostSetFingerprint,
          expectedHostCount: configuration.expectedHostCount,
        },
      }),
    };
    const boot = trial.bootId.slice('linux:'.length).replaceAll('-', '');
    let complete = false;
    for (let page = 0; page < PAGES_PER_ROUND && !complete; page += 1) {
      const result = await invoke(linuxBotMessagesArgv(trial, progress.cursor));
      if (result?.code !== 0 || result.writes !== 0 || result.stderr !== '') refuse('SERVICE_IO_FAILED');
      const entries = parseLinuxBotMessages(result.stdout);
      for (const { record, message } of entries) {
        if (record._BOOT_ID !== boot || record._SYSTEMD_UNIT !== trial.unitName ||
            record._SYSTEMD_INVOCATION_ID !== trial.invocationId || record._PID !== String(trial.mainPid) ||
            record.__CURSOR === progress.cursor) refuse('SERVICE_TRIAL_NOT_OBSERVED');
        progress.cursor = record.__CURSOR;
        // Ordinary log text, and a message that journald did not return as text, is no evidence.
        if (typeof message !== 'string' || !message.startsWith('{')) continue;
        try { progress.reducer.consume('child', Buffer.from(`${message}\n`, 'utf8')); }
        catch { refuse('SERVICE_TRIAL_NOT_OBSERVED'); }
      }
      complete = entries.length < LINUX_BOT_JOURNAL_LIMITS.messagePage;
    }
    const now = clock();
    if (!Number.isSafeInteger(now) || now > trial.boundaryMs + LINUX_BOT_READY_WITHIN_MS) refuse('SERVICE_STARTUP_TIMEOUT');
    const latest = progress.reducer.snapshot();
    // With unread records left, a later event may already have withdrawn this one.
    if (!complete || latest?.ready !== true) return null;
    return {
      applicationEvidenceFingerprint: latest.applicationStateFingerprint,
      connectivityObservation: 'last-observed-connected',
    };
  };
}
