import { createHash, randomUUID } from "node:crypto";
import { isAbsolute, join, resolve } from "node:path";
import {
  V0_LIMITS,
  INVOKE_OWNERSHIP_RETENTION_MS,
  isGateRequestEvent,
} from "@gjc-remote/shared";
import { sanitizeErrorMessage } from "./reconnect.js";
import { SdkLiveInputRouter, scopeKey, trackedInputError } from "./sdk-live-input-router.js";

const GATE_KINDS = new Set(["question", "approval", "execution"]);
// @gajae-code/agent-core 0.19.0 can emit an `agent_end` checkpoint before
// continuing these mid-run maintenance outcomes. AgentSession normally
// suppresses them, but they still are not terminal if an injected/session seam
// exposes one.
const CONTINUING_MAINTENANCE_OUTCOMES = new Set([
  "pruned",
  "compacted",
  "promoted",
]);
const APPROVAL_DECISIONS = ["approve", "request-changes", "reject"];
const EXECUTION_DECISIONS = ["approve", "decline"];
const SAFE_FAILURE_CODE = /^[A-Za-z0-9._-]+$/;
const SAFE_FAILURE_CODE_MAX = 64;
const SDK_IDLE_TIMEOUT_MS = 5 * 60 * 1000;
const SDK_HARD_CAP_MS = 30 * 60 * 1000;
// #35: while a workflow gate is pending the agent loop is blocked awaiting the
// answer, so NO events stream and the idle timer would otherwise reap a healthy
// session. The idle timer is suspended for the gate's lifetime and replaced by
// this dedicated window; on expiry the run fails (and the session disposes) with
// a distinct error, converting the ask.timeout default-0 infinite hang into a
// bounded failure. Clamped to <= hardCapMs (the absolute backstop still wins).
const SDK_GATE_ANSWER_WINDOW_MS = 10 * 60 * 1000;

function resolveDuration(optionValue, envValue, fallback, envName) {
  const candidates = [optionValue, Number(envValue), fallback];
  for (const candidate of candidates) {
    if (
      Number.isInteger(candidate) &&
      candidate > 0 &&
      candidate <= INVOKE_OWNERSHIP_RETENTION_MS
    ) {
      return candidate;
    }
  }
  if (envName && envValue !== undefined && `${envValue}`.trim() !== "") {
    console.warn(
      `gjc-remote daemon: ${envName}=${JSON.stringify(envValue)} is not a positive ` +
        `duration; falling back to ${fallback}ms.`
    );
  }
  return fallback;
}

// #35: resolve the gate-answer window, then clamp it to hardCapMs so the
// absolute backstop always remains the outer bound. A configured window that
// exceeds hardCapMs is honoured up to the cap with a one-time warning.
function resolveGateWindow(optionValue, envValue, fallback, hardCapMs, envName) {
  const resolved = resolveDuration(optionValue, envValue, fallback, envName);
  if (resolved > hardCapMs) {
    // Only warn when an operator explicitly configured an oversized window; a
    // default that merely exceeds a (small) hard-cap is clamped silently.
    const envNumber = Number(envValue);
    const explicit =
      (typeof optionValue === "number" &&
        Number.isFinite(optionValue) &&
        optionValue > 0) ||
      (Number.isFinite(envNumber) && envNumber > 0);
    if (explicit) {
      console.warn(
        `gjc-remote daemon: gate-answer window ${resolved}ms exceeds the hard-cap ` +
          `${hardCapMs}ms; clamping to the hard-cap.`
      );
    }
    return hardCapMs;
  }
  return resolved;
}

// #35: derive a human-facing prompt for a gate_request event from a WorkflowGate.
function gatePrompt(gate) {
  const context = gate?.context ?? {};
  for (const candidate of [context.prompt, context.title, context.summary]) {
    if (typeof candidate === "string" && candidate.trim().length > 0) {
      return candidate;
    }
  }
  return "The workflow is waiting for your answer.";
}

function isPlainRecord(value) {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function hasOnlyKeys(value, allowed) {
  return Object.keys(value).every((key) => allowed.has(key));
}

function sameArray(left, right) {
  return (
    Array.isArray(left) &&
    left.length === right.length &&
    left.every((value, index) => value === right[index])
  );
}

// SDK 0.20.0 has two concrete gate-answer schema families. AskTool gates use
// buildAskGateAnswerSchema() and approval/execution gates use decision objects.
// Recognize only those producer shapes: inventing a scalar fallback would turn a
// transport limitation into a workflow decision the SDK never received.
function gateAnswerCodec(gate) {
  if (!GATE_KINDS.has(gate?.kind) || !isPlainRecord(gate?.schema)) return undefined;
  const schema = gate.schema;
  const properties = schema.properties;
  if (
    schema.type !== "object" ||
    schema.additionalProperties !== false ||
    !isPlainRecord(properties)
  ) {
    return undefined;
  }

  const options = Array.isArray(gate.options) ? gate.options : [];
  const labels = [];
  for (const option of options) {
    if (
      !isPlainRecord(option) ||
      typeof option.label !== "string" ||
      option.label.length === 0
    ) {
      return undefined;
    }
    labels.push(option.label);
  }

  const selected = properties.selected;
  const state = gate.context?.stage_state;
  if (
    isPlainRecord(selected) &&
    selected.type === "array" &&
    selected.uniqueItems === true &&
    isPlainRecord(selected.items) &&
    sameArray(selected.items.enum, labels) &&
    isPlainRecord(properties.other) &&
    properties.other.type === "boolean" &&
    isPlainRecord(properties.custom) &&
    properties.custom.type === "string" &&
    isPlainRecord(properties.action) &&
    sameArray(properties.action.enum, ["answer", "clarify"]) &&
    isPlainRecord(properties.question) &&
    properties.question.type === "string" &&
    Array.isArray(schema.anyOf) &&
    schema.anyOf.length === 3 &&
    isPlainRecord(state) &&
    typeof state.multi === "boolean" &&
    typeof state.allow_empty === "boolean" &&
    sameArray(state.options, labels) &&
    state.other_option === "Other (type your own)" &&
    state.clarification_action === "clarify" &&
    options.every((option) =>
      isPlainRecord(option.value) &&
      Object.keys(option.value).length === 1 &&
      Object.hasOwn(option.value, "selected") &&
      Array.isArray(option.value.selected) &&
      option.value.selected.length === 1 &&
      option.value.selected[0] === option.label
    )
  ) {
    return {
      type: "ask",
      labels,
      multi: state.multi,
      allowEmpty: state.allow_empty,
    };
  }

  const decision = properties.decision;
  const expectedDecisions =
    gate.kind === "approval"
      ? APPROVAL_DECISIONS
      : gate.kind === "execution"
        ? EXECUTION_DECISIONS
        : undefined;
  const detailKey = gate.kind === "approval" ? "comments" : "reason";
  const clickableDecisions = gate.kind === "approval"
    ? APPROVAL_DECISIONS.filter((decision) => decision !== "request-changes")
    : expectedDecisions;
  if (
    expectedDecisions &&
    isPlainRecord(decision) &&
    decision.type === "string" &&
    sameArray(decision.enum, expectedDecisions) &&
    sameArray(schema.required, ["decision"]) &&
    hasOnlyKeys(properties, new Set(["decision", detailKey])) &&
    isPlainRecord(properties[detailKey]) &&
    properties[detailKey].type === "string" &&
    options.length === clickableDecisions.length &&
    options.every(
      (option, index) =>
        isPlainRecord(option.value) &&
        Object.keys(option.value).length === 1 &&
        Object.hasOwn(option.value, "decision") &&
        option.value.decision === clickableDecisions[index] &&
        option.label === clickableDecisions[index]
    )
  ) {
    return { type: gate.kind, decisions: expectedDecisions, detailKey };
  }

  return undefined;
}

function parseStructuredGateAnswer(answer) {
  if (typeof answer !== "string") {
    return { ok: false, error: "gate answer must be text" };
  }
  const text = answer.trim();
  if (!text.startsWith("{") && !text.startsWith("[")) {
    return { ok: true, text };
  }
  try {
    const parsed = JSON.parse(text);
    if (!isPlainRecord(parsed)) {
      return { ok: false, error: "structured gate answer must be an object" };
    }
    return { ok: true, text, structured: parsed };
  } catch {
    return { ok: false, error: "structured gate answer is not valid JSON" };
  }
}

function validateAskAnswerShape(answer, codec) {
  if (!isPlainRecord(answer)) return false;
  if (answer.action === "clarify") {
    return (
      hasOnlyKeys(answer, new Set(["action", "question"])) &&
      typeof answer.question === "string" &&
      /\S/u.test(answer.question)
    );
  }
  if (
    !hasOnlyKeys(answer, new Set(["selected", "other", "custom", "action"])) ||
    (answer.action !== undefined && answer.action !== "answer") ||
    !Array.isArray(answer.selected) ||
    !answer.selected.every(
      (selection) =>
        typeof selection === "string" && codec.labels.includes(selection)
    ) ||
    new Set(answer.selected).size !== answer.selected.length ||
    (!codec.multi && answer.selected.length > 1)
  ) {
    return false;
  }
  if (answer.other === true) {
    return (
      (codec.multi || answer.selected.length === 0) &&
      typeof answer.custom === "string" &&
      /\S/u.test(answer.custom)
    );
  }
  return (
    (answer.other === undefined || answer.other === false) &&
    answer.custom === undefined &&
    (codec.allowEmpty || answer.selected.length > 0)
  );
}

function validateDecisionAnswerShape(answer, codec) {
  if (
    !isPlainRecord(answer) ||
    !hasOnlyKeys(answer, new Set(["decision", codec.detailKey])) ||
    !codec.decisions.includes(answer.decision)
  ) {
    return false;
  }
  const detail = answer[codec.detailKey];
  if (detail !== undefined && typeof detail !== "string") return false;
  return !(
    codec.type === "approval" &&
    answer.decision === "request-changes" &&
    (typeof detail !== "string" || detail.trim() === "")
  );
}

function matchGateChoice(options, text) {
  const byLabel = options.find(
    (option) => option.label.toLowerCase() === text.toLowerCase()
  );
  if (byLabel) return byLabel;
  const index = Number(text);
  if (Number.isInteger(index) && index >= 1 && index <= options.length) {
    return options[index - 1];
  }
  return undefined;
}

// Encode the daemon's bounded text answer into the exact object unions emitted
// by SDK 0.20.0. JSON objects are the explicit route for multi-select,
// clarification, custom-answer disambiguation, and decision comments/reasons.
function encodeGateAnswer(gate, answer) {
  const codec = gateAnswerCodec(gate);
  if (!codec) return { ok: false, error: "unsupported workflow gate schema" };
  const parsed = parseStructuredGateAnswer(answer);
  if (!parsed.ok) return parsed;

  if (parsed.structured) {
    const valid =
      codec.type === "ask"
        ? validateAskAnswerShape(parsed.structured, codec)
        : validateDecisionAnswerShape(parsed.structured, codec);
    return valid
      ? { ok: true, answer: parsed.structured }
      : { ok: false, error: "unsupported gate answer shape" };
  }

  const options = Array.isArray(gate.options) ? gate.options : [];
  const choice = matchGateChoice(options, parsed.text);
  if (codec.type === "ask") {
    if (choice) return { ok: true, answer: { selected: [choice.label] } };
    if (parsed.text === "") {
      return codec.allowEmpty
        ? { ok: true, answer: { selected: [] } }
        : { ok: false, error: "gate answer must not be empty" };
    }
    return {
      ok: true,
      answer: { selected: [], other: true, custom: answer },
    };
  }

  if (codec.type === "approval" && parsed.text.toLowerCase() === "request-changes") {
    return {
      ok: false,
      error: "request-changes requires structured comments",
    };
  }
  if (!choice) return { ok: false, error: "unsupported gate decision" };
  return { ok: true, answer: { decision: choice.value.decision } };
}

function sanitizedFailure(error, fallbackCode = "prompt_failed") {
  let candidate;
  try {
    candidate = error?.code;
  } catch {
    candidate = undefined;
  }
  const code =
    typeof candidate === "string" &&
    candidate.length <= SAFE_FAILURE_CODE_MAX &&
    SAFE_FAILURE_CODE.test(candidate)
      ? candidate
      : fallbackCode;
  return { code, message: "Prompt submission failed." };
}

function sdkTerminalError(outcome) {
  const error = new Error(
    `GJC SDK invocation failed${outcome.code ? ` (${outcome.code})` : ""}`
  );
  if (outcome.code) error.code = outcome.code;
  error.terminalDisposition = outcome.disposition;
  return error;
}

function failedTerminalOutcome(failure) {
  return { disposition: "failed", code: failure.code };
}

function timedOutTerminalError(message) {
  const error = new Error(message);
  error.terminalDisposition = "timed_out";
  error.interruptionConfirmed = false;
  return error;
}

function lastAssistantMessage(messages) {
  if (!Array.isArray(messages)) return undefined;
  for (let index = messages.length - 1; index >= 0; index -= 1) {
    const message = messages[index];
    if (isPlainRecord(message) && message.role === "assistant") return message;
  }
  return undefined;
}

function assistantHasActivity(message) {
  let content;
  try {
    content = message.content;
  } catch {
    return false;
  }
  if (typeof content === "string") return content.trim().length > 0;
  if (!Array.isArray(content)) return false;
  return content.some((block) => {
    if (!isPlainRecord(block) || typeof block.type !== "string") return false;
    if (block.type !== "text") return block.type.length > 0;
    return typeof block.text === "string" && block.text.trim().length > 0;
  });
}

// An agent_end is a readiness boundary, not evidence that its work succeeded.
// Mirror the installed SDK host's terminal classification without retaining raw
// provider error text. Explicit event-level dispositions win over all assistant
// content because a partial assistant message is not proof that a paused,
// cancelled, or failed run completed.
function terminalOutcome(event, reportedFailure) {
  if (event?.stopReason === "paused") return { disposition: "paused" };
  if (event?.stopReason === "cancelled") {
    return { disposition: "cancelled", code: "aborted" };
  }
  if (event.stopReason === "maintenance") {
    if (event.maintenanceOutcome === "failed") {
      return failedTerminalOutcome(
        sanitizedFailure(undefined, "context_maintenance_failed")
      );
    }
    if (event.maintenanceOutcome === "aborted") {
      return failedTerminalOutcome(sanitizedFailure(undefined, "aborted"));
    }
  }
  if (reportedFailure) {
    return failedTerminalOutcome(reportedFailure);
  }
  if (event.stopReason !== "completed") {
    return failedTerminalOutcome(sanitizedFailure(undefined));
  }

  let messages;
  try {
    messages = event.messages;
  } catch {
    messages = undefined;
  }
  const assistant = lastAssistantMessage(messages);
  if (!assistant) {
    return failedTerminalOutcome(sanitizedFailure(undefined));
  }

  let stopReason;
  try {
    stopReason = assistant.stopReason;
  } catch {
    return failedTerminalOutcome(sanitizedFailure(undefined));
  }
  if (stopReason === "aborted") {
    return {
      disposition: "cancelled",
      code: sanitizedFailure(undefined, "aborted").code,
    };
  }
  if (stopReason === "error") {
    let status;
    try {
      status = assistant.errorStatus ?? assistant.transportFailure?.status;
    } catch {
      status = undefined;
    }
    if (status === 402 || status === 429) {
      return failedTerminalOutcome(
        sanitizedFailure(undefined, `provider_http_${status}`)
      );
    }
    return failedTerminalOutcome(
      sanitizedFailure({ code: assistant.errorCode }, "provider_rejected")
    );
  }
  return assistantHasActivity(assistant)
    ? { disposition: "completed" }
    : failedTerminalOutcome(sanitizedFailure(undefined));
}

function isTerminalAgentEnd(event) {
  return (
    event?.type === "agent_end" &&
    !(
      event.stopReason === "maintenance" &&
      CONTINUING_MAINTENANCE_OUTCOMES.has(event.maintenanceOutcome)
    )
  );
}

/**
 * Load only the canonical SDK surfaces this daemon needs, rather than the
 * package-root barrel (`@gajae-code/coding-agent`) which pulls the entire
 * runtime graph — TUI/modes and browser/puppeteer tools — into the daemon
 * process. `@gajae-code/coding-agent/sdk` exports `createAgentSession`;
 * `.../session/session-manager` provides the public `SessionManager` needed for
 * the daemon's dedicated transcript directory.
 */
async function loadCanonicalSdk() {
  const [{ createAgentSession }, { SessionManager }] = await Promise.all([
    import("@gajae-code/coding-agent/sdk"),
    import("@gajae-code/coding-agent/session/session-manager"),
  ]);
  return { createAgentSession, SessionManager };
}

export function resolveSdkSessionDirectory(workDir, sessionRoot) {
  if (sessionRoot === undefined) {
    return join(workDir, ".gjc-remote-session");
  }
  if (typeof sessionRoot !== "string" || !isAbsolute(sessionRoot)) {
    throw new TypeError("sessionRoot must be an absolute path");
  }
  const workDirHash = createHash("sha256").update(resolve(workDir)).digest("hex");
  return join(sessionRoot, workDirHash);
}

function validateProfileBinding(profileBinding) {
  if (profileBinding === undefined) return;
  if (
    !isPlainRecord(profileBinding) ||
    !Object.isFrozen(profileBinding) ||
    typeof profileBinding.agentDir !== "string" ||
    !isAbsolute(profileBinding.agentDir) ||
    typeof profileBinding.assertCurrent !== "function" ||
    typeof profileBinding.subscribeWithdrawal !== "function"
  ) {
    throw new TypeError("profileBinding must be a frozen profile binding with an absolute agentDir");
  }
}

function profileWithdrawnError() {
  const error = new Error("SDK profile sharing was withdrawn");
  error.code = "SDK_PROFILE_WITHDRAWN";
  return error;
}

function profileLiveUnsupportedError() {
  const error = new Error("Live SDK input is unsupported for a guarded profile");
  error.code = "SDK_PROFILE_LIVE_UNSUPPORTED";
  return error;
}

function assertProfileCurrent(profileBinding) {
  if (profileBinding === undefined) return;
  try {
    profileBinding.assertCurrent();
  } catch (error) {
    if (error?.code === "ERR_SDK_PROFILE_TARGET_REFUSED") throw error;
    throw profileWithdrawnError();
  }
}

function validateSdkDisposedHook(onSdkDisposed) {
  if (onSdkDisposed !== undefined && typeof onSdkDisposed !== "function") {
    throw new TypeError("onSdkDisposed must be a function");
  }
}

function withSdkDisposalState(error, sdkDisposalState) {
  try {
    Object.defineProperty(error, "sdkDisposalState", {
      value: sdkDisposalState,
      configurable: true,
      enumerable: true,
    });
    return error;
  } catch {
    // A primitive or frozen rejection cannot carry lifetime evidence. Preserve
    // it as the cause, including its error code when readable.
    const failure = new Error("GJC SDK session operation failed", { cause: error });
    try {
      if (typeof error?.code === "string") failure.code = error.code;
    } catch {
      // The original rejection remains available as cause.
    }
    failure.sdkDisposalState = sdkDisposalState;
    return failure;
  }
}

async function disposeSdkSession(session, onSdkDisposed, profileBinding) {
  // Profile pins always need the retained owner's own proof of completion.
  let join = profileBinding !== undefined;
  try {
    try {
      await session.dispose();
    } catch (error) {
      if (
        error?.name !== "SessionDisposalIncompleteError" ||
        typeof session.awaitDisposeCompletion !== "function"
      ) {
        throw error;
      }
      // SDK 0.20.0 bounds dispose() for its caller, not for the retained
      // teardown owner. Its deadline is not a failure: that owner decides. The
      // pool bounds its own callers. Only this error names the running step.
      console.error(`gjc-remote daemon: SDK session cleanup continues: ${sanitizeErrorMessage(error)}`);
      join = true;
    }
    if (join) await session.awaitDisposeCompletion();
  } catch (error) {
    throw withSdkDisposalState(error, "unconfirmed");
  }
  try {
    await onSdkDisposed?.();
  } catch (error) {
    throw withSdkDisposalState(error, "disposed");
  }
}

// Creation failures expose sdkDisposalState: not_created lets the caller release
// its pins; disposed means onSdkDisposed was invoked after confirmed teardown;
// unconfirmed requires retaining pins, including a rejecting SDK factory whose
// internals never returned a session. No rejection alone proves SDK disposal.
export async function createSdkSession(
  workDir,
  loadSdk = loadCanonicalSdk,
  { sessionRoot, profileBinding, onSdkDisposed } = {}
) {
  let session;
  let sdkDisposalState = "not_created";
  try {
    const sessionDir = resolveSdkSessionDirectory(workDir, sessionRoot);
    validateProfileBinding(profileBinding);
    validateSdkDisposedHook(onSdkDisposed);
    assertProfileCurrent(profileBinding);
    const { createAgentSession, SessionManager } = await loadSdk();
    assertProfileCurrent(profileBinding);
    const sessionManager = SessionManager.create(workDir, sessionDir);
    // SDK 0.20.0 creates an isolated Settings.loadForScope({ cwd, agentDir })
    // instance when `settings` is omitted and closes that owned scope from
    // AgentSession.dispose(). Supplying a clone here would transfer ownership to
    // the daemon and bypass that lifecycle.
    assertProfileCurrent(profileBinding);
    sdkDisposalState = "unconfirmed";
    ({ session } = await createAgentSession({
      cwd: workDir,
      sessionManager,
      ...(profileBinding === undefined
        ? {}
        : {
            agentDir: profileBinding.agentDir,
            profileAuthority: "custom",
            // A verified target lease may pin local-only auth discovery. Keep
            // its snapshot intact rather than re-resolving ambient broker config.
            ...(Object.hasOwn(profileBinding, "startupAuthConfig")
              ? { startupAuthConfig: profileBinding.startupAuthConfig }
              : {}),
          }),
    }));
    assertProfileCurrent(profileBinding);
    await applyConfiguredModelProfile(session, { profileBinding });
    assertProfileCurrent(profileBinding);
    return new SdkSession(session, { profileBinding, onSdkDisposed });
  } catch (error) {
    // The raw AgentSession is not yet owned by an SdkSession/SessionPool, so
    // dispose it here to avoid leaking the underlying runtime on a failed
    // activation or a withdrawn binding before publication.
    if (session !== undefined) {
      try {
        await disposeSdkSession(session, onSdkDisposed, profileBinding);
        sdkDisposalState = "disposed";
      } catch (disposalError) {
        sdkDisposalState = disposalError.sdkDisposalState;
        console.error(
          "gjc-remote daemon: failed to finish unpublished session disposal."
        );
      }
    }
    throw withSdkDisposalState(error, sdkDisposalState);
  }
}

/**
 * Replicate the model-profile activation the interactive CLI runs at startup.
 *
 * Bare `createAgentSession` only reads an already-resolved `settings.model`; it
 * does NOT expand `modelProfile.default` (a profile reference) into concrete
 * role→model assignments. A host configured with a profile (and empty
 * `modelRoles`) therefore falls through to the SDK's "first available" model —
 * commonly an unauthenticated model — so prompts return empty text under a
 * hidden `stopReason: "error"` (the "ok:true, hasText:false" silent failure).
 *
 * Resolution reads the profile from the SDK-owned scope-local
 * `session.settings`, so a project-level `modelProfile.default` override is
 * honoured in that directory. `AgentSession.activateModelProfileForControl()`
 * is the 0.20.0 public nonvisual, session-scoped activation surface; it never
 * persists `modelProfile.default`. A misconfigured/uncredentialed profile
 * throws here, which fails session creation loudly instead of silently serving
 * a broken session.
 *
 * `GJC_MODEL_PROFILE` overrides the configured profile name when set.
 */
export async function applyConfiguredModelProfile(session, { profileBinding } = {}) {
  assertProfileCurrent(profileBinding);
  const settings = session.settings;
  const configured = settings.get("modelProfile.default");
  const envOverride = (process.env.GJC_MODEL_PROFILE ?? "").trim();
  const configuredName = typeof configured === "string" ? configured.trim() : "";
  const profileName = envOverride || configuredName;

  if (!profileName) {
    if (configured !== undefined && configuredName === "") {
      // A present-but-unusable modelProfile.default (non-string or blank) is a
      // misconfiguration, not an unconfigured host — do not mask it as "none".
      console.warn(
        "gjc-remote daemon: modelProfile.default is set but not a usable " +
          `profile name (${JSON.stringify(configured)}); ignoring it. The SDK ` +
          "default model may be unauthenticated and return empty responses."
      );
    } else {
      console.warn(
        "gjc-remote daemon: no model profile configured " +
          "(modelProfile.default / GJC_MODEL_PROFILE); the SDK default model may " +
          "be unauthenticated and return empty responses."
      );
    }
    return;
  }

  assertProfileCurrent(profileBinding);
  try {
    await session.activateModelProfileForControl(profileName);
  } catch (error) {
    throw new Error(
      `gjc-remote daemon: failed to activate model profile "${profileName}": ${
        error instanceof Error ? error.message : String(error)
      }`,
      { cause: error }
    );
  }
}

/**
 * Adapts an embedded AgentSession to the command/event interface formerly
 * provided by the RPC transport.
 */
export class SdkSession {
  #profileBinding;
  #profileWithdrawalError;
  #profileUnsubscribe;
  #onSdkDisposed;

  constructor(session, options = {}) {
    validateProfileBinding(options.profileBinding);
    validateSdkDisposedHook(options.onSdkDisposed);
    this.#profileBinding = options.profileBinding;
    this.#onSdkDisposed = options.onSdkDisposed;
    this.session = session;
    this.closed = false;
    this.queue = Promise.resolve();
    this.queuedCommands = 0;
    this.ownedQueueTickets = new Set();
    this.activePromptRuns = 0;
    this.adapterWaiterCancellations = new Set();
    this.inFlightGateAnswers = new Set();
    this.disposePromise = undefined;
    this.setTimeoutFn = options.setTimeoutFn ?? setTimeout;
    this.clearTimeoutFn = options.clearTimeoutFn ?? clearTimeout;
    // idleTimeoutMs bounds silence between streamed events; hardCapMs is the
    // absolute per-run backstop that fires even under continuous activity and
    // always disposes the underlying session. Both default to the same values
    // as the bot's invoke idle/hard-cap (5min / 30min). There is deliberately
    // NO cross-process comparison here: the bot and daemon run in separate
    // processes with independent env, so the daemon cannot see the bot's cap.
    // Guaranteeing daemon hardCapMs >= bot invokeHardCapMs (so a bot that gives
    // up first never orphans a still-running daemon session) requires the bot
    // to advertise its cap over the wire plus a daemon-side warning / cancel
    // frame — tracked as the #35 (R10) follow-up, out of scope for #36.
    this.idleTimeoutMs = resolveDuration(
      options.idleTimeoutMs,
      process.env.GJC_SDK_IDLE_TIMEOUT_MS,
      SDK_IDLE_TIMEOUT_MS,
      "GJC_SDK_IDLE_TIMEOUT_MS"
    );
    this.hardCapMs = resolveDuration(
      options.hardCapMs,
      process.env.GJC_SDK_HARD_CAP_MS,
      SDK_HARD_CAP_MS,
      "GJC_SDK_HARD_CAP_MS"
    );
    this.gateAnswerWindowMs = resolveGateWindow(
      options.gateAnswerWindowMs,
      process.env.GJC_GATE_ANSWER_WINDOW_MS,
      SDK_GATE_ANSWER_WINDOW_MS,
      this.hardCapMs,
      "GJC_GATE_ANSWER_WINDOW_MS"
    );
    // #35: gateId -> { gate, emitter, controller, response? }. At most one gate is
    // registered at a time; a concurrent gate is rejected (see #handleGateEmitted)
    // so the first resolver is never overwritten. Each entry stores the OWNING
    // run's idle controller so answerGate resumes exactly that run (multiple
    // prompt runs can share this session when channels map to one workDir).
    this.pendingGates = new Map();
    // One successor may be emitted while its accepted predecessor is still
    // advancing. It is held off-stream until the predecessor's exact response
    // has a completed resolution; the owning run's existing gate/hard-cap
    // timers bound this candidate.
    this.deferredGateCandidate = undefined;
    this.trackedWork = new Set();
    this.submissionIds = new Set();
    this.inputRouter = new SdkLiveInputRouter(session, {
      classifyTerminal: terminalOutcome,
      sanitizeFailure: sanitizedFailure,
      isTerminal: isTerminalAgentEnd,
      onFatal: (error) => {
        this.#closeAdapter(error);
        void this.#disposeUnderlying().catch(() => {});
      },
    });
    // One gate/output owner per logical run; joined controls never replace it.
    this.activeGateRuns = [];
    // #35: the session-level workflow-gate subscription is registered ONCE
    // (lazily, on the first prompt run) rather than per-run, so a single emitted
    // gate is not delivered to — and self-rejected by — every concurrent run's
    // listener.
    this.gateSubscribed = false;
    this.gateEmitter = undefined;
    this.gateUnsubscribe = undefined;
    if (this.#profileBinding !== undefined) {
      try {
        this.#assertProfileCurrent();
        this.#profileUnsubscribe = this.#profileBinding.subscribeWithdrawal(
          () => this.#withdrawProfile()
        );
        if (typeof this.#profileUnsubscribe !== "function") {
          throw new TypeError("profileBinding subscription must return an unsubscribe function");
        }
        this.#assertProfileCurrent();
      } catch (error) {
        this.#unsubscribeProfile();
        throw error;
      }
    }
  }

  #assertProfileCurrent() {
    if (this.#profileWithdrawalError) throw this.#profileWithdrawalError;
    try {
      assertProfileCurrent(this.#profileBinding);
    } catch (error) {
      this.#withdrawProfile(error);
    }
    if (this.#profileWithdrawalError) throw this.#profileWithdrawalError;
  }

  #withdrawProfile(error) {
    this.#profileWithdrawalError ??= error ?? profileWithdrawnError();
    // Withdrawal forbids new work, not the continuation of an already-started
    // SDK operation. Do not close the router, quarantine gates, or cancel runs.
    for (const ticket of [...this.ownedQueueTickets]) {
      if (ticket.phase === "queued") {
        this.#rejectOwnedQueueTicket(ticket, this.#profileWithdrawalError);
      }
    }
  }

  #unsubscribeProfile() {
    const unsubscribe = this.#profileUnsubscribe;
    this.#profileUnsubscribe = undefined;
    try {
      unsubscribe?.();
    } catch {
      // The latched withdrawal/closed state still fences this adapter.
    }
  }

  isBusy() {
    return (
      this.queuedCommands > 0 ||
      this.ownedQueueTickets.size > 0 ||
      this.trackedWork.size > 0 ||
      this.inFlightGateAnswers.size > 0 ||
      this.activePromptRuns > 0 ||
      this.pendingGates.size > 0 ||
      this.deferredGateCandidate !== undefined
    );
  }
  send(command, onEvent, timeoutMs = this.idleTimeoutMs) {
    return this.sendOwned(randomUUID(), command, onEvent, timeoutMs).result;
  }

  sendOwned(
    ownerId,
    command,
    onEvent,
    timeoutMs = this.idleTimeoutMs,
    { onActivate } = {}
  ) {
    const ticket = this.#createOwnedQueueTicket(ownerId);
    if (typeof ownerId !== "string") {
      this.#rejectOwnedQueueTicket(ticket, new Error("Invalid SDK queue owner"));
      return ticket.publicTicket;
    }
    if (this.closed) {
      this.#rejectOwnedQueueTicket(ticket, new Error("GJC SDK session is not running"));
      return ticket.publicTicket;
    }
    if (onActivate !== undefined && typeof onActivate !== "function") {
      this.#rejectOwnedQueueTicket(
        ticket,
        new Error("Invalid SDK queue activation callback")
      );
      return ticket.publicTicket;
    }
    try {
      this.#assertProfileCurrent();
    } catch (error) {
      this.#rejectOwnedQueueTicket(ticket, error);
      return ticket.publicTicket;
    }
    const isLiveControl =
      command?.type === "steer" || command?.type === "follow_up";
    if (isLiveControl) {
      this.ownedQueueTickets.add(ticket);
      void Promise.resolve().then(() => {
        if (ticket.phase !== "queued") return;
        if (this.closed) {
          this.#rejectOwnedQueueTicket(
            ticket,
            new Error("GJC SDK session is not running")
          );
          return;
        }
        this.#assertProfileCurrent();
        if (this.activePromptRuns > 0 || this.trackedWork.size > 0) {
          if (this.#profileBinding !== undefined) {
            // The public tracked API has no profile fence at SDK dequeue.
            // Refuse before submission rather than claim a cancel race is safe.
            this.#rejectOwnedQueueTicket(ticket, profileLiveUnsupportedError());
            return;
          }
          this.#submitTrackedControl(command, onEvent, timeoutMs, ticket, onActivate);
          return;
        }
        this.#enqueue(command, onEvent, timeoutMs, ticket, onActivate);
      }).catch((error) => this.#rejectOwnedQueueTicket(ticket, error));
      return ticket.publicTicket;
    }
    this.#enqueue(command, onEvent, timeoutMs, ticket, onActivate);
    return ticket.publicTicket;
  }

  #createOwnedQueueTicket(ownerId) {
    const ticket = {
      ownerId,
      phase: "queued",
      settled: false,
      resolve: undefined,
      reject: undefined,
      publicTicket: undefined,
      revoke: undefined,
    };
    const result = new Promise((resolve, reject) => {
      ticket.resolve = resolve;
      ticket.reject = reject;
    });
    ticket.publicTicket = {
      result,
      revokeBeforeStart: () => {
        if (ticket.phase !== "queued") return false;
        if (ticket.revoke) return ticket.revoke();
        ticket.phase = "terminal";
        ticket.settled = true;
        this.ownedQueueTickets.delete(ticket);
        ticket.resolve({ revokedBeforeStart: true });
        return true;
      },
      get phase() {
        return ticket.phase;
      },
    };
    return ticket;
  }

  #resolveOwnedQueueTicket(ticket, value) {
    if (ticket.settled) return;
    ticket.phase = "terminal";
    ticket.settled = true;
    this.ownedQueueTickets.delete(ticket);
    ticket.resolve(value);
  }

  #rejectOwnedQueueTicket(ticket, error) {
    if (ticket.settled) return;
    ticket.phase = "terminal";
    ticket.settled = true;
    this.ownedQueueTickets.delete(ticket);
    ticket.reject(error);
  }

  #enqueue(
    command,
    onEvent,
    timeoutMs,
    ticket = this.#createOwnedQueueTicket(randomUUID()),
    onActivate
  ) {
    this.queuedCommands += 1;
    this.ownedQueueTickets.add(ticket);
    const run = this.queue
      .then(async () => {
        if (ticket.phase !== "queued") return;
        if (this.closed) throw new Error("GJC SDK session is not running");
        // Live admissions do not occupy this serial tail. A root/model command
        // waits for the accepted tracked work without blocking later controls
        // from being admitted into the current SDK run.
        while (this.trackedWork.size > 0 || this.inFlightGateAnswers.size > 0) {
          await Promise.allSettled([...this.trackedWork, ...this.inFlightGateAnswers]);
          if (this.closed) throw new Error("GJC SDK session is not running");
          if (ticket.phase !== "queued") return;
        }
        this.#assertProfileCurrent();
        ticket.phase = "active";
        onActivate?.();
        return this.#dispatch(command, onEvent, timeoutMs, ticket.ownerId);
      })
      .then(
        (value) => this.#resolveOwnedQueueTicket(ticket, value),
        (error) => this.#rejectOwnedQueueTicket(ticket, error)
      )
      .finally(() => {
        this.queuedCommands -= 1;
      });
    this.queue = run.catch(() => {});
    return ticket.publicTicket;
  }

  async #dispatch(command, onEvent, timeoutMs, ownerId) {
    this.#assertProfileCurrent();
    if (!command || typeof command !== "object") {
      throw new Error("Invalid SDK session command");
    }

    switch (command.type) {
      case "get_available_models":
      case "list_models": {
        this.#assertProfileCurrent();
        const models = this.session.getAvailableModels().map(({ id, name, provider }) => ({
          id,
          name,
          provider,
        }));
        onEvent({
          type: "response",
          command: command.type,
          success: true,
          models,
          data: { models },
        });
        return;
      }
      case "set_model": {
        this.#assertProfileCurrent();
        const model = this.session
          .getAvailableModels()
          .find(
            (candidate) =>
              candidate.provider === command.provider && candidate.id === command.modelId
          );
        if (!model) {
          throw new Error(`Model is not available: ${command.provider}/${command.modelId}`);
        }
        await this.#withTimeout(() => {
          this.#assertProfileCurrent();
          return this.session.setModel(model);
        }, timeoutMs);
        onEvent({
          type: "response",
          command: command.type,
          success: true,
          data: { provider: model.provider, modelId: model.id },
        });
        return;
      }
      case "prompt":
        return this.#runPromptCommand(command, onEvent, timeoutMs, ownerId);
      case "steer":
      case "follow_up":
        if (this.#profileBinding !== undefined) throw profileLiveUnsupportedError();
        return this.#runPromptCommand(
          { type: "prompt", message: command.message },
          onEvent,
          timeoutMs,
          ownerId
        );
      default:
        throw new Error(`Unknown SDK session command: ${command.type}`);
    }
  }

  async #runPromptCommand(command, onEvent, timeoutMs, ownerId) {
    let promptActive = true;
    let promptFailure;
    let resultOutcome;
    let cohort;
    // #35: track this run before registering the session-level gate listener.
    // SDK 0.19.0 replays durable pending gates synchronously from
    // onGateEmitted(), so subscribing first would see no owner and quarantine a
    // valid resumed gate.
    const gateRun = { ownerId, onEvent, controller: undefined };
    this.activeGateRuns.push(gateRun);
    this.activePromptRuns += 1;
    const markPromptInactive = () => {
      if (!promptActive) return;
      promptActive = false;
      this.activePromptRuns -= 1;
    };
    try {
      cohort = this.inputRouter.openPrimary(gateRun);
      this.#ensureGateSubscription();
      await this.#withStreamingTimeout(
        async () => {
          const message = command.message;
          this.#assertProfileCurrent();
          let promptSubmission;
          try {
            promptSubmission = this.session.prompt(message);
          } catch (error) {
            promptSubmission = Promise.reject(error);
          }
          const promptOutcome = Promise.resolve(promptSubmission).then(
            () => ({ ok: true }),
            (error) => ({
              ok: false,
              failure: sanitizedFailure(error),
            })
          );
          cohort.promptOutcome = promptOutcome;
          const first = await this.#withAdapterClose(() => Promise.race([
            promptOutcome.then((outcome) => ({ type: "prompt", outcome })),
            cohort.terminal.then(() => ({ type: "terminal" })),
          ]));
          if (
            first.type === "prompt" &&
            !first.outcome.ok &&
            !gateRun.sawAgentStart &&
            !cohort.ended
          ) {
            throw sdkTerminalError(failedTerminalOutcome(first.outcome.failure));
          }
          const outcome =
            first.type === "prompt" ? first.outcome : await this.#withAdapterClose(() => promptOutcome);
          if (!outcome.ok) promptFailure = outcome.failure;
          // Select root-only execution evidence after this exact public prompt
          // settles. Raw ends cannot publish readiness or tracked receipts.
          resultOutcome = await this.#withAdapterClose(() => this.inputRouter.primaryResult(cohort));
        },
        timeoutMs,
        this.hardCapMs,
        this.gateAnswerWindowMs,
        (controller) => {
          gateRun.controller = controller;
          if (this.pendingGates.size > 0 || this.inputRouter.hasPendingGate()) {
            controller.suspendForGate();
          }
        }
      );
      const outcomeAtTerminal = resultOutcome;
      if (outcomeAtTerminal?.disposition !== "completed") {
        throw sdkTerminalError(
          outcomeAtTerminal ?? failedTerminalOutcome(sanitizedFailure(undefined))
        );
      }
      if (promptFailure) {
        throw sdkTerminalError(failedTerminalOutcome(promptFailure));
      }
      if (gateRun.eventConsumerError) throw gateRun.eventConsumerError;
      return outcomeAtTerminal;
    } finally {
      markPromptInactive();
      if (cohort) this.inputRouter.release();
      this.#retireRun(gateRun);
      if (this.closed) throw this.closeError;
    }
  }

  #retireRun(gateRun) {
      for (const [gateId, entry] of this.pendingGates) {
        if (entry.owner !== gateRun) continue;
        // answerGate owns cleanup while a direct resolution is in flight. The
        // accepted gate can wake the run before resolveGate returns its receipt;
        // quarantining it in that window would race the SDK completion path.
        if (entry.resolving) continue;
        this.pendingGates.delete(gateId);
        if (this.pendingGates.size === 0 && !this.inputRouter.hasPendingGate()) {
          for (const activeRun of this.activeGateRuns) activeRun.controller?.resumeAfterGate();
        }
        this.#quarantineGate(entry.emitter, gateId);
      }
      if (this.deferredGateCandidate?.owner === gateRun) {
        const candidate = this.deferredGateCandidate;
        this.deferredGateCandidate = undefined;
        this.#quarantineGate(candidate.emitter, candidate.gate.gate_id);
      }
      const runIndex = this.activeGateRuns.indexOf(gateRun);
      if (runIndex >= 0) this.activeGateRuns.splice(runIndex, 1);
  }

  #submitTrackedControl(command, onEvent, timeoutMs, ticket, onActivate) {
    const delivery = command.type === "steer" ? "steer" : "followUp";
    const preflight = new AbortController();
    const owner = { ownerId: ticket.ownerId, onEvent, controller: undefined };
    let committed = false;
    let handle;
    let registered = false;
    let cancellationRequested = false;
    let cohort;
    const token = {};
    this.inputRouter.expectExecution(token);
    this.activeGateRuns.push(owner);
    ticket.revoke = () => {
      if (cancellationRequested) return false;
      if (handle) {
        // False is an authoritative lost dequeue race, not removal proof.
        let cancelled;
        try { cancelled = handle.cancel(); } catch {
          const error = trackedInputError("queue cancellation failed");
          this.#closeAdapter(error);
          void this.#disposeUnderlying().catch(() => {});
          return false;
        }
        if (typeof cancelled !== "boolean") {
          const error = trackedInputError("invalid queue cancellation receipt");
          this.#closeAdapter(error);
          void this.#disposeUnderlying().catch(() => {});
          return false;
        }
        if (cancelled !== true) return false;
        cancellationRequested = true;
        return true;
      }
      if (committed) return false;
      cancellationRequested = true;
      preflight.abort();
      this.#resolveOwnedQueueTicket(ticket, { revokedBeforeStart: true });
      return true;
    };
    const validateIdentity = (receipt) => {
      if (!isPlainRecord(receipt) || receipt.submissionId !== handle.submissionId || receipt.delivery !== delivery) {
        throw trackedInputError("receipt identity mismatch");
      }
    };
    const removed = (receipt) => receipt.disposition === "removed" &&
      (receipt.reason === "cancelled" || receipt.reason === "removed" || receipt.reason === "refused");
    const work = this.#withStreamingTimeout(async () => {
      if (typeof this.session.submitUserMessage !== "function") {
        throw trackedInputError("submitUserMessage is unavailable");
      }
      const submission = this.session.submitUserMessage(command.message, {
        deliverAs: delivery,
        trackSubmission: true,
        queuePolicy: "sequential",
        preflightSignal: preflight.signal,
        onPreflightAcceptCommit: () => {
          if (preflight.signal.aborted) {
            const error = new Error("SDK input admission was revoked");
            error.code = "prompt_preflight_cancelled";
            throw error;
          }
          committed = true;
        },
      });
      // Contain late handles after disposal too. Never leave an unobserved
      // rejecting SDK lifecycle promise, even when admission itself lost a race.
      handle = await this.#withAdapterClose(() => Promise.resolve(submission).then((value) => {
        for (const promise of [value?.admitted, value?.execution, value?.terminal]) {
          if (promise && typeof promise.then === "function") Promise.resolve(promise).catch(() => {});
        }
        if (this.closed || preflight.signal.aborted) value?.cancel?.();
        return value;
      }));
      if (!handle || typeof handle.submissionId !== "string" || handle.submissionId.length === 0 ||
          this.submissionIds.has(handle.submissionId) || typeof handle.cancel !== "function" ||
          ![handle.admitted, handle.execution, handle.terminal].every((promise) => promise && typeof promise.then === "function")) {
        throw trackedInputError("malformed or duplicate submission handle");
      }
      this.submissionIds.add(handle.submissionId);
      registered = true;
      const admission = await this.#withAdapterClose(() => handle.admitted);
      validateIdentity(admission);
      if (admission.queuePolicy !== "sequential") throw trackedInputError("admission queue policy mismatch");
      owner.controller.suspendForQueue();
      const execution = await this.#withAdapterClose(() => handle.execution);
      validateIdentity(execution);
      if (removed(execution)) {
        this.inputRouter.forgetExecution(token);
        owner.controller.resumeAfterQueue();
        const terminal = await this.#withAdapterClose(() => handle.terminal);
        validateIdentity(terminal);
        if (!removed(terminal) || terminal.reason !== execution.reason) throw trackedInputError("removal terminal mismatch");
        // A positive SDK run-start refusal proves nonexecution, not successful
        // caller revocation. Only the matching receipt pair can fail this control.
        if (execution.reason === "refused") {
          throw sdkTerminalError(failedTerminalOutcome(sanitizedFailure(undefined, "input_refused")));
        }
        return { revokedBeforeStart: true };
      }
      if (!["joined-current-run", "promoted-to-run"].includes(execution.disposition) || !scopeKey(execution.attemptScope)) {
        throw trackedInputError("invalid execution receipt");
      }
      if (cancellationRequested) throw trackedInputError("cancelled input executed");
      cohort = this.inputRouter.bindExecution(token, execution, owner, () => {
        ticket.phase = "active";
        owner.controller.resumeAfterQueue();
        try { onActivate?.(); } catch (error) {
          owner.eventConsumerError = error instanceof Error ? error : new Error("SDK activation consumer failed");
        }
      });
      const terminal = await this.#withAdapterClose(() => handle.terminal);
      validateIdentity(terminal);
      if (terminal.disposition !== "completed" || !scopeKey(terminal.attemptScope)) {
        throw trackedInputError("executed input lacks completed terminal receipt");
      }
      const outcome = await this.#withAdapterClose(() => this.inputRouter.finalTerminal(cohort, terminal.attemptScope));
      if (outcome.disposition !== "completed") throw sdkTerminalError(outcome);
      if (cohort.promptOutcome) {
        const promptOutcome = await this.#withAdapterClose(() => cohort.promptOutcome);
        if (!promptOutcome.ok) throw sdkTerminalError(failedTerminalOutcome(promptOutcome.failure));
      }
      if (cohort.owner.eventConsumerError) throw cohort.owner.eventConsumerError;
      if (owner.eventConsumerError) throw owner.eventConsumerError;
      return outcome;
    }, timeoutMs, this.hardCapMs, this.gateAnswerWindowMs, (controller) => {
      owner.controller = controller;
      if (this.pendingGates.size > 0 || this.inputRouter.hasPendingGate()) controller.suspendForGate();
    }).finally(() => {
      preflight.abort();
      this.inputRouter.forgetExecution(token);
      this.inputRouter.release();
      this.#retireRun(owner);
      if (registered) this.submissionIds.delete(handle.submissionId);
      this.trackedWork.delete(work);
    }).then(
      (value) => {
        if (this.closed) this.#rejectOwnedQueueTicket(ticket, this.closeError);
        else this.#resolveOwnedQueueTicket(ticket, value);
      },
      (error) => {
        if (!ticket.settled) this.#rejectOwnedQueueTicket(ticket,
          error?.terminalDisposition || error === this.closeError ? error : sdkTerminalError(failedTerminalOutcome(sanitizedFailure(error))));
        if (error?.code === "SDK_TRACKED_INPUT_CONTRACT") {
          this.#closeAdapter(error);
          void this.#disposeUnderlying().catch(() => {});
        }
      }
    ).catch((error) => {
      this.trackedWork.delete(work);
      if (registered) this.submissionIds.delete(handle.submissionId);
      this.#closeAdapter(error);
      void this.#disposeUnderlying().catch(() => {});
    });
    this.trackedWork.add(work);
  }

  // #35: register the workflow-gate subscription once for the whole session.
  // Sessions without a remote-answer emitter are marked subscribed so we never
  // install a partial gate path.
  #ensureGateSubscription() {
    if (this.gateSubscribed) return;
    this.gateSubscribed = true;
    const emitter = this.session.getWorkflowGateEmitter?.();
    if (
      emitter?.supportsRemoteGateAnswers?.() !== true ||
      typeof emitter.onGateEmitted !== "function"
    ) {
      return;
    }
    this.gateEmitter = emitter;
    this.gateUnsubscribe = emitter.onGateEmitted((gate) => {
      try {
        this.inputRouter.gate(gate, (owner) => this.#handleGateEmitted(gate, emitter, owner));
        if (this.pendingGates.size > 0 || this.inputRouter.hasPendingGate()) {
          for (const run of this.activeGateRuns) run.controller?.suspendForGate();
        }
      } catch (error) {
        this.#quarantineGate(emitter, gate?.gate_id);
        this.#closeAdapter(error);
        void this.#disposeUnderlying().catch(() => {});
      }
    });
  }

  // A workflow gate opened during an active run. Register it, suspend the
  // owning run's idle timer, and synthesize one complete bounded gate_request;
  // unrepresentable content is quarantined rather than truncated.
  #handleGateEmitted(gate, gateEmitter, owner) {
    const gateId = gate?.gate_id;
    if (typeof gateId !== "string" || gateId.length === 0) return;
    // The single session-level listener can be invoked more than once for the
    // same gate on some SDK builds; treat a re-delivery as an idempotent no-op.
    if (
      this.pendingGates.has(gateId) ||
      this.deferredGateCandidate?.gate?.gate_id === gateId
    ) {
      return;
    }
    const predecessorState =
      this.#retireCompletedGateBeforeSuccessor(gateEmitter);
    if (this.pendingGates.size > 0) {
      if (predecessorState === "accepted_incomplete") {
        this.#deferGateCandidate(gate, gateEmitter, owner);
        return;
      }
      // Concurrent-gate guard: never overwrite the first resolver. Best-effort
      // reject the newcomer so it does not hang; the first gate stays pending.
      console.warn(
        `gjc-remote daemon: rejecting concurrent workflow gate ${gateId}; a gate is already pending.`
      );
      this.#quarantineGate(gateEmitter, gateId);
      return;
    }
    this.#presentGate(gate, gateEmitter, owner);
  }

  #presentGate(gate, gateEmitter, deferredOwner, deferredEvent, deferredPresentationId) {
    const gateId = gate.gate_id;
    const gateRun = deferredOwner;
    if (!gateRun || !this.activeGateRuns.includes(gateRun)) {
      this.#quarantineGate(gateEmitter, gateId);
      return;
    }
    const presentationId = deferredPresentationId ?? randomUUID();
    const event =
      deferredEvent ??
      this.#buildGateRequestEvent(gate, gateId, presentationId);
    if (!event) {
      // A malformed/oversized gate the bot could not render; do not hang the run.
      console.error(
        `gjc-remote daemon: dropping unrenderable workflow gate ${gateId}.`
      );
      this.#quarantineGate(gateEmitter, gateId);
      return;
    }
    this.pendingGates.set(gateId, {
      gate,
      emitter: gateEmitter,
      owner: gateRun,
      controller: gateRun.controller,
      ownerId: gateRun.ownerId,
      presentationId,
      state: "awaiting_presentation",
    });
    for (const activeRun of this.activeGateRuns) {
      activeRun.controller?.suspendForGate();
    }
    try {
      gateRun.onEvent(event);
    } catch {
      console.error("gjc-remote daemon: failed to emit gate_request event.");
    }
  }

  #deferGateCandidate(gate, gateEmitter, owner) {
    const gateId = gate.gate_id;
    if (this.deferredGateCandidate) {
      console.warn(
        `gjc-remote daemon: rejecting concurrent workflow gate ${gateId}; a successor is already deferred.`
      );
      this.#quarantineGate(gateEmitter, gateId);
      return;
    }
    const presentationId = randomUUID();
    const event = this.#buildGateRequestEvent(gate, gateId, presentationId);
    if (!owner || !event) {
      this.#quarantineGate(gateEmitter, gateId);
      return;
    }
    this.deferredGateCandidate = {
      gate,
      emitter: gateEmitter,
      owner,
      event,
      presentationId,
    };
  }

  #discardDeferredGateCandidate() {
    const candidate = this.deferredGateCandidate;
    if (!candidate) return;
    this.deferredGateCandidate = undefined;
    this.#quarantineGate(candidate.emitter, candidate.gate.gate_id);
  }

  // Build a complete protocol-conforming gate request. Refuse rather than
  // silently truncate any prompt, choice, or label outside the wire bounds.
  #buildGateRequestEvent(gate, gateId, presentationId) {
    const codec = gateAnswerCodec(gate);
    if (!codec) return undefined;
    const kind = gate.kind;
    const prompt = gatePrompt(gate);
    const options = Array.isArray(gate?.options) ? gate.options : [];
    if (
      prompt.length > V0_LIMITS.GATE_PROMPT ||
      options.length > V0_LIMITS.MAX_CHOICES ||
      options.some(
        (option) =>
          typeof option.label !== "string" ||
          option.label.length === 0 ||
          option.label.length > V0_LIMITS.CHOICE_LABEL
      )
    ) {
      return undefined;
    }
    const choices =
      options.length > 0
        ? options.map((option) => ({
            value: codec.type === "ask" ? option.label : option.value.decision,
            label: option.label,
          }))
        : undefined;
    const event = {
      type: "gate_request",
      gateId,
      presentationId,
      prompt,
      kind,
      ...(codec.type === "ask" && codec.multi === true ? { multi: true } : {}),
      ...(choices ? { choices } : {}),
    };
    return isGateRequestEvent(event) ? event : undefined;
  }

  #gateResolutionState(entry) {
    if (!entry.response) {
      return { kind: "none" };
    }
    if (typeof entry.emitter.lookupCompletedResolution !== "function") {
      return { kind: "unknown" };
    }
    try {
      const state = entry.emitter.lookupCompletedResolution(entry.response);
      if (state?.kind === "completed" || state?.kind === "accepted_incomplete") {
        // Exact response-bound acceptance is monotonic, including observations
        // made while admitting a successor before the resolve receipt arrives.
        entry.accepted = true;
      }
      return state?.kind === "completed" ||
        state?.kind === "accepted_incomplete"
        ? state
        : { kind: state?.kind === "none" ? "none" : "unknown" };
    } catch {
      return { kind: "unknown" };
    }
  }

  // Accepted persistence removes a gate from listPendingGates before its
  // continuation is terminalized and advanced. Only the SDK's exact
  // response-bound completed lookup authorizes retirement.
  #retireCompletedGateBeforeSuccessor(gateEmitter) {
    for (const [gateId, entry] of this.pendingGates) {
      if (entry.emitter !== gateEmitter || !entry.resolving || !entry.response) {
        continue;
      }
      const state = this.#gateResolutionState(entry);
      if (state.kind === "completed") {
        this.#retirePendingGate(gateId, entry);
        this.#flushDeferredGateCandidate(entry);
        return "completed";
      }
      if (state.kind === "accepted_incomplete") return state.kind;
    }
    return "none";
  }

  #flushDeferredGateCandidate(completedEntry) {
    if (
      this.pendingGates.size > 0 ||
      this.#gateResolutionState(completedEntry).kind !== "completed"
    ) {
      return false;
    }
    const candidate = this.deferredGateCandidate;
    if (!candidate) return false;
    this.deferredGateCandidate = undefined;
    this.#presentGate(
      candidate.gate,
      candidate.emitter,
      candidate.owner,
      candidate.event,
      candidate.presentationId
    );
    return true;
  }

  #retirePendingGate(gateId, entry) {
    if (this.pendingGates.get(gateId) !== entry) return false;
    this.pendingGates.delete(gateId);
    if (this.pendingGates.size === 0 && !this.inputRouter.hasPendingGate()) {
      for (const activeRun of this.activeGateRuns) {
        activeRun.controller?.resumeAfterGate();
      }
    }
    return true;
  }

  presentGate(ownerId, gateId, presentationId, presentationAttemptId) {
    if (
      typeof ownerId !== "string" ||
      typeof gateId !== "string" ||
      gateId.length === 0 ||
      gateId.length > V0_LIMITS.GATE_ID ||
      typeof presentationId !== "string" ||
      presentationId.length === 0 ||
      presentationId.length > V0_LIMITS.REQUEST_ID ||
      typeof presentationAttemptId !== "string" ||
      presentationAttemptId.length === 0 ||
      presentationAttemptId.length > V0_LIMITS.REQUEST_ID
    ) {
      return false;
    }
    const entry = this.pendingGates.get(gateId);
    if (
      !entry ||
      entry.ownerId !== ownerId ||
      entry.presentationId !== presentationId
    ) {
      return false;
    }
    if (entry.state === "answerable") {
      return entry.presentationAttemptId === presentationAttemptId;
    }
    if (entry.state !== "awaiting_presentation") return false;
    entry.presentationAttemptId = presentationAttemptId;
    entry.state = "answerable";
    return true;
  }

  abandonGate(ownerId, gateId, presentationId) {
    if (
      typeof ownerId !== "string" ||
      typeof gateId !== "string" ||
      gateId.length === 0 ||
      gateId.length > V0_LIMITS.GATE_ID ||
      typeof presentationId !== "string" ||
      presentationId.length === 0 ||
      presentationId.length > V0_LIMITS.REQUEST_ID
    ) {
      return false;
    }
    const entry = this.pendingGates.get(gateId);
    if (
      !entry ||
      entry.ownerId !== ownerId ||
      entry.presentationId !== presentationId ||
      (entry.state !== "awaiting_presentation" && entry.state !== "answerable")
    ) {
      return false;
    }
    this.#retirePendingGate(gateId, entry);
    this.#quarantineGate(entry.emitter, gateId);
    return true;
  }

  quarantineOwnedGates(ownerId) {
    if (typeof ownerId !== "string") return false;
    let quarantined = false;
    for (const [gateId, entry] of [...this.pendingGates]) {
      if (
        entry.ownerId !== ownerId ||
        (entry.state !== "awaiting_presentation" && entry.state !== "answerable")
      ) {
        continue;
      }
      this.#retirePendingGate(gateId, entry);
      this.#quarantineGate(entry.emitter, gateId);
      quarantined = true;
    }
    return quarantined;
  }

  // Resolve an answerable, exactly-owned gate. Runs concurrently with the
  // blocked prompt run that is awaiting the SDK resolution.
  async answerGate(ownerId, gateId, presentationId, answer) {
    if (this.closed) return { ok: false, error: "session is closed" };
    const entry = this.pendingGates.get(gateId);
    if (!entry) return { ok: false, error: "no pending gate for id" };
    if (
      entry.ownerId !== ownerId ||
      entry.presentationId !== presentationId ||
      entry.state !== "answerable"
    ) {
      return { ok: false, error: "workflow gate is not answerable" };
    }
    if (entry.resolving) {
      return { ok: false, error: "gate answer is already being resolved" };
    }
    // A retained response belongs to the original resolution attempt. A replay
    // must reconcile that exact binding, never encode or submit another answer.
    if (entry.response) {
      const completed = this.#gateResolutionState(entry);
      if (completed.kind === "completed") {
        this.#retirePendingGate(gateId, entry);
        this.#flushDeferredGateCandidate(entry);
        return { ok: true, resolution: completed.resolution };
      }
      return { ok: false, error: "workflow gate is no longer answerable" };
    }
    this.#assertProfileCurrent();
    const encoded = encodeGateAnswer(entry.gate, answer);
    if (!encoded.ok) return encoded;
    entry.resolving = true;
    const response = {
      gate_id: gateId,
      answer: encoded.answer,
      // One gate accepts one answer. Binding retries to its immutable gate id
      // gives the SDK recovery APIs a stable idempotency identity without
      // retaining or hashing user answer content.
      idempotency_key: `gjc-remote:${gateId}`,
    };
    entry.response = response;
    let submitted = false;
    try {
      // This adapter does not publish through the SDK presentation arbiter, so
      // the direct-control proof is `not_published`, matching the SDK 0.19.0
      // workflow.gate_answer path. Without this proof resolveGate accepts the
      // answer durably and then rejects because no terminal controller exists.
      this.#assertProfileCurrent();
      if (entry.emitter.prepareTerminalization?.(gateId, "not_published") !== true) {
        entry.response = undefined;
        return { ok: false, error: "workflow gate is no longer answerable" };
      }
      const resolution = await this.#awaitGateOperation(
        () => {
          this.#assertProfileCurrent();
          submitted = true;
          return entry.emitter.resolveGate(response);
        }
      );
      if (resolution?.status === "rejected") {
        entry.response = undefined;
        this.#discardDeferredGateCandidate();
        entry.emitter.clearPreparedTerminalization?.(gateId);
        return {
          ok: false,
          error: "workflow gate answer was rejected",
          resolution,
        };
      }
      if (resolution?.status !== "accepted") {
        entry.response = undefined;
        this.#discardDeferredGateCandidate();
        entry.emitter.clearPreparedTerminalization?.(gateId);
        return {
          ok: false,
          error: "workflow gate returned an invalid resolution",
        };
      }
      entry.accepted = true;
      let completed = this.#gateResolutionState(entry);
      if (completed.kind === "accepted_incomplete") {
        await this.#awaitGateOperation(
          () => entry.emitter.recoverAcceptedGates?.()
        );
        completed = this.#gateResolutionState(entry);
      }
      if (completed.kind !== "completed") {
        return {
          ok: false,
          error: "workflow gate resolution is incomplete",
          resolution,
        };
      }
      this.#retirePendingGate(gateId, entry);
      this.#flushDeferredGateCandidate(entry);
      return { ok: true, resolution: completed.resolution };
    } catch (error) {
      if (!submitted && error?.code === "SDK_PROFILE_WITHDRAWN") {
        entry.emitter.clearPreparedTerminalization?.(gateId);
        entry.response = undefined;
        throw error;
      }
      if (this.closed) {
        return { ok: false, error: "session is closed" };
      }
      // resolveGate can lose its response after durable acceptance. Reconcile
      // through the exact public recovery surfaces before classifying failure.
      let completed = this.#gateResolutionState(entry);
      try {
        if (completed?.kind === "accepted_incomplete") {
          await this.#awaitGateOperation(
            () => entry.emitter.recoverAcceptedGates?.()
          );
          completed = this.#gateResolutionState(entry);
        }
        if (completed?.kind === "completed") {
          this.#retirePendingGate(gateId, entry);
          this.#flushDeferredGateCandidate(entry);
          return { ok: true, resolution: completed.resolution };
        }
        if (completed?.kind === "accepted_incomplete") {
          return {
            ok: false,
            error: "workflow gate resolution is incomplete",
          };
        }
      } catch {
        // Preserve the original resolution failure below.
      }
      if (this.closed) {
        return { ok: false, error: "session is closed" };
      }
      // Recovery or lookup failure does not revoke durable acceptance. Keep
      // the response and any deferred successor until exact completion or close.
      if (entry.accepted || completed.kind === "unknown") {
        return { ok: false, error: "workflow gate answer failed" };
      }
      const stillPending =
        entry.emitter
          .listPendingGates?.()
          .some((gate) => gate?.gate_id === gateId) === true;
      if (stillPending) {
        entry.emitter.clearPreparedTerminalization?.(gateId);
        entry.response = undefined;
      } else {
        this.#retirePendingGate(gateId, entry);
        this.#quarantineGate(entry.emitter, gateId);
        this.#discardDeferredGateCandidate();
      }
      return {
        ok: false,
        error: "workflow gate answer failed",
      };
    } finally {
      if (this.pendingGates.get(gateId) === entry) {
        entry.resolving = false;
      }
    }
  }

  #quarantineGate(gateEmitter, gateId) {
    try {
      // SDK 0.19.0's quarantine surface revokes the continuation and rejects
      // its waiter. Sending `answer:null` is not a rejection operation: schema
      // validation can leave the gate pending forever.
      gateEmitter?.quarantineGate?.(gateId);
    } catch {
      // Best-effort: the concurrent run's own idle/hard-cap still bounds it.
    }
  }

  #withAdapterClose(operation) {
    if (this.closed) return Promise.reject(this.closeError ?? new Error("GJC SDK session was disposed"));
    let active = true;
    let rejectClosed;
    const closed = new Promise((_, reject) => {
      rejectClosed = reject;
    });
    const cancel = (error) => {
      if (!active) return;
      active = false;
      rejectClosed(error);
    };
    this.adapterWaiterCancellations.add(cancel);
    let result;
    try {
      result = operation();
    } catch (error) {
      result = Promise.reject(error);
    }
    return Promise.race([Promise.resolve(result), closed]).finally(() => {
      active = false;
      this.adapterWaiterCancellations.delete(cancel);
    });
  }

  async #awaitGateOperation(operation) {
    const waiter = this.#withAdapterClose(operation);
    this.inFlightGateAnswers.add(waiter);
    try {
      return await waiter;
    } finally {
      this.inFlightGateAnswers.delete(waiter);
    }
  }

  #closeAdapter(error) {
    this.closed = true;
    this.closeError ??= error;
    this.#unsubscribeProfile();
    for (const gate of this.inputRouter.pendingGateValues()) {
      this.#quarantineGate(this.gateEmitter, gate?.gate_id);
    }
    this.inputRouter.close();
    try {
      this.gateUnsubscribe?.();
    } catch {
      // Best-effort: the underlying session is being disposed below.
    }
    this.gateUnsubscribe = undefined;
    for (const [gateId, entry] of this.pendingGates) {
      this.#quarantineGate(entry.emitter, gateId);
    }
    this.pendingGates.clear();
    this.#discardDeferredGateCandidate();
    for (const ticket of [...this.ownedQueueTickets]) {
      if (ticket.phase === "queued") this.#rejectOwnedQueueTicket(ticket, error);
    }
    for (const cancel of [...this.adapterWaiterCancellations]) {
      cancel(error);
    }
  }

  async #withTimeout(operation, timeoutMs) {
    const timeoutError = timedOutTerminalError("SDK command timed out");
    let timer;
    const timeout = new Promise((_, reject) => {
      timer = this.setTimeoutFn(() => reject(timeoutError), timeoutMs);
    });

    try {
      return await Promise.race([this.#withAdapterClose(operation), timeout]);
    } catch (error) {
      if (error === timeoutError) {
        this.#closeAdapter(timeoutError);
        void this.#disposeUnderlying().catch(() => {});
      }
      throw error;
    } finally {
      this.clearTimeoutFn(timer);
    }
  }
  async #withStreamingTimeout(operation, idleMs, hardCapMs, gateWindowMs, onArm) {
    const idleError = timedOutTerminalError("SDK command timed out");
    const hardCapError = timedOutTerminalError(
      "SDK command exceeded absolute hard-cap"
    );
    const gateError = timedOutTerminalError("SDK gate answer window expired");
    let idleTimer;
    let hardCapTimer;
    let gateTimer;
    let rejectTimeout;
    const timeout = new Promise((_, reject) => {
      rejectTimeout = reject;
    });
    let settled = false;
    let gateSuspended = false;
    let queueSuspended = false;
    const armIdle = () => {
      if (settled || gateSuspended || queueSuspended) return;
      this.clearTimeoutFn(idleTimer);
      idleTimer = this.setTimeoutFn(() => rejectTimeout(idleError), idleMs);
    };
    const suspendForQueue = () => {
      if (settled || queueSuspended) return;
      queueSuspended = true;
      this.clearTimeoutFn(idleTimer);
    };
    const resumeAfterQueue = () => {
      if (settled || !queueSuspended) return;
      queueSuspended = false;
      armIdle();
    };
    // #35: while a workflow gate is pending, stop the idle timer and bound the
    // wait by the dedicated gate-answer window instead. Idempotent: repeated
    // suspend/resume calls are safe no-ops.
    const suspendForGate = () => {
      if (settled || gateSuspended) return;
      gateSuspended = true;
      this.clearTimeoutFn(idleTimer);
      gateTimer = this.setTimeoutFn(() => {
        if (this.inputRouter.hasPendingGate()) {
          gateError.code = "SDK_TRACKED_INPUT_GATE_OWNERSHIP";
          gateError.message = "SDK workflow gate ownership is not provable from public run events";
        }
        rejectTimeout(gateError);
      }, gateWindowMs);
    };
    const resumeAfterGate = () => {
      if (settled || !gateSuspended) return;
      gateSuspended = false;
      this.clearTimeoutFn(gateTimer);
      armIdle();
    };
    armIdle();
    hardCapTimer = this.setTimeoutFn(() => rejectTimeout(hardCapError), hardCapMs);

    onArm?.({ arm: armIdle, suspendForGate, resumeAfterGate, suspendForQueue, resumeAfterQueue });

    try {
      return await Promise.race([this.#withAdapterClose(operation), timeout]);
    } catch (error) {
      if (error === idleError || error === hardCapError || error === gateError) {
        this.#closeAdapter(error);
        // #35: a timeout/hard-cap/gate-window expiry tears down the session via
        // #disposeUnderlying (not the public dispose()). #closeAdapter already
        // rejects every sibling waiter and fences any pending gate.
        void this.#disposeUnderlying().catch(() => {});
      }
      throw error;
    } finally {
      settled = true;
      this.clearTimeoutFn(idleTimer);
      this.clearTimeoutFn(hardCapTimer);
      this.clearTimeoutFn(gateTimer);
    }
  }

  #disposeUnderlying() {
    if (!this.disposePromise) {
      this.disposePromise = Promise.resolve().then(() =>
        disposeSdkSession(this.session, this.#onSdkDisposed, this.#profileBinding)
      );
    }
    return this.disposePromise;
  }

  async dispose() {
    this.#closeAdapter(new Error("GJC SDK session was disposed"));
    const disposal = this.#disposeUnderlying();
    const commands = Promise.allSettled([
      this.queue,
      ...this.trackedWork,
      ...this.inFlightGateAnswers,
    ]);
    const [disposalResult] = await Promise.allSettled([disposal]);
    await commands;
    this.activeGateRuns.length = 0;
    if (disposalResult.status === "rejected") throw disposalResult.reason;
  }
}
