import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import test from "node:test";
import { managedHostSetFingerprint } from "@gjc-remote/shared/mapping-envelope";
import { linuxBotStartupBinding, validateServiceStartupObservationEvent } from "@gjc-remote/shared/service-startup-observation";
import { createBotServiceStartupReporter, resolveBotServiceContext } from "../src/service-startup-reporter.js";

const h = (label) => createHash("sha256").update(label).digest("hex");
const context = Object.freeze({
  schemaVersion: 1, component: "bot", serviceKey: "bot", processEpochFingerprint: h("epoch"),
  effectiveConfigFingerprint: h("config"), configSourceIdentityFingerprint: h("source"),
  launchFingerprint: h("launch"), runtimePolicyFingerprint: h("policy"),
  bootstrapClosureFingerprint: h("closure"), scopeFingerprint: h("scope"),
});

function sink({ fail = false } = {}) {
  const writable = new EventEmitter();
  writable.lines = [];
  writable.write = (bytes, callback) => {
    writable.lines.push(Buffer.from(bytes).toString("utf8"));
    queueMicrotask(() => callback(fail ? new Error("EPIPE") : undefined));
    return true;
  };
  return writable;
}

function fakeRegistry() {
  const registry = { listener: "closed", ids: [] };
  registry.getServiceStartupSnapshot = () => ({ listener: registry.listener, connectedHostIds: [...registry.ids] });
  return registry;
}

test("bot reporter emits bound, deduplicated listener/Discord/exact-host transitions", async () => {
  const tokensByHostId = new Map([["prod-1", "a"], ["prod-2", "b"]]);
  const writable = sink();
  const reporter = createBotServiceStartupReporter({ context, tokensByHostId, writable, onFailure: assert.fail });
  const registry = fakeRegistry();
  reporter.attachRegistry(registry);
  registry.listener = "listening";
  reporter.report();
  reporter.report();
  reporter.setDiscord("connected");
  registry.ids = ["prod-1", "intruder"];
  reporter.report();
  registry.ids = ["prod-2", "prod-1"];
  reporter.report();
  await reporter.flush();
  const binding = {
    component: "bot", serviceKey: "bot", processEpochFingerprint: h("epoch"),
    effectiveConfigFingerprint: h("config"), configSourceIdentityFingerprint: h("source"),
  };
  const events = writable.lines.map((line) => {
    assert.equal(line.endsWith("\n"), true);
    return validateServiceStartupObservationEvent(JSON.parse(line), { binding, expectedState: reporter.expectedState });
  });
  assert.deepEqual(events.map((event) => event.sequence), [1, 2, 3, 4, 5]);
  assert.deepEqual(events.map(({ state }) => [state.listener, state.discord, state.connectedHostCount]), [
    ["closed", "disconnected", 0],
    ["listening", "disconnected", 0],
    ["listening", "connected", 0],
    ["listening", "connected", 1],
    ["listening", "connected", 2],
  ]);
  assert.equal(events[4].state.connectedHostSetFingerprint, managedHostSetFingerprint(tokensByHostId));
  assert.equal(events[3].state.connectedHostSetFingerprint, managedHostSetFingerprint(new Map([["prod-1", true]])));
  assert.equal(reporter.expectedState.expectedHostCount, 2);
  assert.equal(writable.lines.join("").includes("\"a\""), false);
});

test("a systemd start is bound to its invocation and process, and nothing changes without the marker", async () => {
  const INVOCATION_ID = "0b033824cb7a4764b33c3d746c12c785";
  const launch = (overrides = {}, env = {}) => resolveBotServiceContext({
    bootstrapContext: null, platform: "linux", pid: 1602,
    env: { GJC_REMOTE_SYSTEMD_SERVICE: "bot", INVOCATION_ID, ...env }, ...overrides,
  });
  // systemd sets INVOCATION_ID for every unit, also for one the operator wrote.
  assert.equal(launch({ env: { INVOCATION_ID } }), null);
  assert.equal(launch({ env: {}, bootstrapContext: context, platform: "win32" }), context);

  const systemd = launch();
  assert.deepEqual(systemd, linuxBotStartupBinding({ invocationId: INVOCATION_ID, pid: 1602 }));
  assert.notEqual(launch({ pid: 1603 }).processEpochFingerprint, systemd.processEpochFingerprint);
  assert.notEqual(launch({}, { INVOCATION_ID: "1".repeat(32) }).processEpochFingerprint, systemd.processEpochFingerprint);
  assert.notEqual(systemd.effectiveConfigFingerprint, systemd.configSourceIdentityFingerprint);

  const writable = sink();
  const reporter = createBotServiceStartupReporter({ context: systemd, tokensByHostId: new Map([["a", "t"]]), writable, onFailure: assert.fail });
  reporter.attachRegistry(fakeRegistry());
  reporter.report();
  await reporter.flush();
  assert.equal(validateServiceStartupObservationEvent(JSON.parse(writable.lines[0]),
    { binding: systemd, expectedState: reporter.expectedState }).sequence, 1);

  for (const [overrides, env] of [
    [{ platform: "win32" }], [{ bootstrapContext: context }], [{ pid: 0 }],
    [{}, { GJC_REMOTE_SYSTEMD_SERVICE: "" }], [{}, { GJC_REMOTE_SYSTEMD_SERVICE: "daemon" }],
    [{}, { INVOCATION_ID: undefined }], [{}, { INVOCATION_ID: "" }], [{}, { INVOCATION_ID: "0".repeat(32) }],
    [{}, { INVOCATION_ID: INVOCATION_ID.toUpperCase() }], [{}, { INVOCATION_ID: `${INVOCATION_ID}\n` }],
  ]) assert.throws(() => launch(overrides, env), TypeError, JSON.stringify([overrides.platform, env]));
});

test("bot reporter reports a failed writable once and stops emitting", async () => {
  const failures = [];
  const writable = sink({ fail: true });
  const reporter = createBotServiceStartupReporter({
    context, tokensByHostId: new Map(), writable, onFailure: (error) => failures.push(error.code),
  });
  reporter.attachRegistry(fakeRegistry());
  reporter.setDiscord("connected");
  await new Promise((resolve) => setImmediate(resolve));
  reporter.setDiscord("disconnected");
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(failures, ["SERVICE_STARTUP_OBSERVATION_EMITTER_FAILED"]);
});

test("bot reporter refuses non-bot contexts and invalid options", () => {
  assert.throws(() => createBotServiceStartupReporter({
    context: { ...context, component: "daemon" }, tokensByHostId: new Map(), writable: sink(), onFailure() {},
  }), TypeError);
  assert.throws(() => createBotServiceStartupReporter({
    context, tokensByHostId: {}, writable: sink(), onFailure() {},
  }), TypeError);
  const reporter = createBotServiceStartupReporter({ context, tokensByHostId: new Map(), writable: sink(), onFailure() {} });
  assert.throws(() => reporter.setDiscord("ready"), TypeError);
  assert.throws(() => reporter.attachRegistry({}), TypeError);
});
