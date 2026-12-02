import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import {
  PORTABLE_DAEMON_CONSOLE_SOURCE,
  createPortableDaemonProvider,
  parsePortableDaemonConsoleEvidence,
  portableDaemonEnvironment,
  validatePortableDaemonSmokeEvidence,
  validatePortableDaemonSmokeOptions,
  validatePortableDaemonSmokeProjectInputs,
} from "../portable-daemon-smoke.mjs";

const script = fileURLToPath(new URL("../portable-daemon-smoke.mjs", import.meta.url));
const root = resolve(tmpdir(), "portable-daemon-test-payload");
const state = resolve(tmpdir(), "portable-daemon-test-state");
const options = { root, state, mode: "success", runId: "loopback-1" };

function completeFacts(mode) {
  const success = mode === "success";
  return {
    registryAddress: "127.0.0.1", peerCount: 1, registered: true, heartbeat: true,
    invokeCount: 1, toolEvents: 0, invokeOk: success,
    terminal: success ? "completed" : "failed", exactReply: success,
    wsClose: { code: 1000, reason: "daemon shutting down" },
    http: {
      meterRequests: 1, outboundRequests: 1, providerHandlerCalls: success ? 1 : 0,
      senderDeclaredBytes: 150_000, sdkRequestBytes: 150_000, sentBytes: 150_000,
      receiverBytes: success ? 150_000 : null, requestMatched: true,
      httpStatus: success ? 200 : 413, unexpectedRequest: false,
      bodyLimitBytes: (success ? 192 : 128) * 1024,
    },
    console: {
      invalidConsoleEvidence: false, helperPid: 101, daemonPid: 102, ready: 1,
      consoleMembers: 2, ctrlC: "sent", daemonExit: 0, helperExit: 0,
      helperSignal: null, shutdownProblem: 0, hostStateBlocked: 0, forcedCleanup: 0,
      jobActiveProcesses: 0,
    },
  };
}

test("only the fixed two modes and bounded opaque run IDs are accepted", () => {
  for (const mode of ["success", "oversize"]) {
    assert.equal(validatePortableDaemonSmokeOptions({ ...options, mode }).mode, mode);
  }
  for (const mode of [undefined, null, "", "proxy", "Success", 192 * 1024]) {
    assert.throws(() => validatePortableDaemonSmokeOptions({ ...options, mode }), /INVALID_DAEMON_SMOKE_OPTIONS/);
  }
  for (const runId of [null, "", "a".repeat(65), "../id", "id\n", "token=value"]) {
    assert.throws(() => validatePortableDaemonSmokeOptions({ ...options, runId }), /INVALID_DAEMON_SMOKE_OPTIONS/);
  }
});

test("no prompt, upstream, handler, runtime, or helper path can be selected", () => {
  for (const key of ["prompt", "upstream", "handler", "runtime", "helper", "environment", "limit", "command"]) {
    assert.throws(() => validatePortableDaemonSmokeOptions({ ...options, [key]: "not allowed" }), /INVALID_DAEMON_SMOKE_OPTIONS/);
  }
  for (const value of [null, [], Object.create(options)]) {
    assert.throws(() => validatePortableDaemonSmokeOptions(value), /INVALID_DAEMON_SMOKE_OPTIONS/);
  }
});

test("relative, command-quoting, UNC and overlapping scratch paths are refused", () => {
  for (const invalid of ["relative", "", `${state}\n`, `${state}\0`, `${state}\"`, "\\\\server\\share\\state"]) {
    assert.throws(() => validatePortableDaemonSmokeOptions({ ...options, state: invalid }), /INVALID_DAEMON_SMOKE_PATH/);
  }
  for (const overlap of [root, join(root, "scratch"), resolve(root, "..")]) {
    assert.throws(() => validatePortableDaemonSmokeOptions({ ...options, state: overlap }), /DAEMON_SMOKE_STATE_OVERLAP/);
  }
  const verifier = fileURLToPath(new URL("../../", import.meta.url));
  assert.throws(() => validatePortableDaemonSmokeOptions({ ...options, state: join(verifier, "scratch") }), /DAEMON_SMOKE_STATE_OVERLAP/);
});

test("fresh scratch below a separate Git project refuses ancestor .clinerules files and directories", async (t) => {
  const temporary = await mkdtemp(join(tmpdir(), "portable-daemon-project-"));
  try {
    const repository = join(temporary, "qa-repository");
    const scratch = join(repository, "scratch", "fresh-state");
    await mkdir(scratch, { recursive: true });
    // An already-configured temp ancestor is correctly inadmissible, but cannot
    // isolate this regression. The clean guest runs the complete layout check.
    try { await validatePortableDaemonSmokeProjectInputs(scratch); }
    catch (error) {
      if (error.code !== "AMBIENT_PROJECT_INPUT_REFUSED") throw error;
      t.skip("temporary directory already inherits unrelated project inputs");
      return;
    }
    await mkdir(join(repository, ".git"));
    await assert.doesNotReject(validatePortableDaemonSmokeProjectInputs(scratch));
    for (const directory of [repository, join(repository, "scratch"), scratch]) {
      const rules = join(directory, ".clinerules");
      for (const kind of ["file", "directory"]) {
        if (kind === "file") await writeFile(rules, "Fixed defensive fixture rules\n");
        else await mkdir(rules);
        await assert.rejects(validatePortableDaemonSmokeProjectInputs(scratch), /AMBIENT_PROJECT_INPUT_REFUSED/);
        await rm(rules, { recursive: true });
        await assert.doesNotReject(validatePortableDaemonSmokeProjectInputs(scratch));
      }
    }
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
});

test("daemon child environment is an explicit noncredential allowlist", () => {
  const env = portableDaemonEnvironment(state, "generated-fixture-token", 12345);
  assert.deepEqual(Object.keys(env).sort(), [
    "APPDATA", "BOT_WS_URL", "BUN_RUNTIME_TRANSPILER_CACHE_PATH", "GJC_CODING_AGENT_DIR", "GJC_MODEL_PRESET_REGISTRY_DISABLED",
    "GJC_SHUTDOWN_TIMEOUT_MS", "HOME", "HOST_ID", "HOST_LABEL", "HOST_TOKEN", "LOCALAPPDATA",
    "PATH", "SystemRoot", "TEMP", "TMP", "USERPROFILE", "WINDIR",
  ].sort());
  assert.equal(env.BOT_WS_URL, "ws://127.0.0.1:12345/");
  assert.equal(env.GJC_CODING_AGENT_DIR, join(state, "profile"));
  assert.equal(env.HOME, join(state, "home"));
  assert.equal(env.PATH, "C:\\Windows\\System32");
  assert.equal(env.BUN_RUNTIME_TRANSPILER_CACHE_PATH, "0");
  for (const forbidden of ["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "HTTP_PROXY", "HTTPS_PROXY", "NODE_OPTIONS",
    "NODE_PATH", "BUN_OPTIONS", "BUN_INSPECT_PRELOAD", "GJC_SESSION_FACTORY_TEST_INJECTION", "GJC_FIXTURE_HOST_STATE"]) {
    assert.equal(Object.hasOwn(env, forbidden), false);
  }
});

test("both oracles require the measured HTTP and terminal branches, not an error string", () => {
  for (const mode of ["success", "oversize"]) {
    assert.doesNotThrow(() => validatePortableDaemonSmokeEvidence(mode, completeFacts(mode)));
    for (const mutate of [
      (facts) => { facts.http.httpStatus = null; },
      (facts) => { facts.http.httpStatus = mode === "success" ? 413 : 200; },
      (facts) => { facts.http.providerHandlerCalls = mode === "success" ? 0 : 1; },
      (facts) => { facts.http.requestMatched = false; },
      (facts) => { facts.http.sdkRequestBytes = 131_072; facts.http.sentBytes = 131_072; },
      (facts) => { facts.http.sdkRequestBytes = 196_609; facts.http.sentBytes = 196_609; },
      (facts) => { facts.http.sentBytes -= 1; },
      (facts) => { facts.http.senderDeclaredBytes -= 1; },
      (facts) => { facts.http.receiverBytes = mode === "success" ? null : 150_000; },
      (facts) => { facts.http.meterRequests = 2; },
      (facts) => { facts.http.outboundRequests = 2; },
      (facts) => { facts.http.unexpectedRequest = true; },
      (facts) => { facts.terminal = "cancelled"; },
      (facts) => { facts.invokeOk = !facts.invokeOk; },
      (facts) => { facts.exactReply = !facts.exactReply; },
      (facts) => { facts.invokeCount = 2; },
      (facts) => { facts.toolEvents = 1; },
      (facts) => { facts.registered = false; },
      (facts) => { facts.heartbeat = false; },
      (facts) => { facts.peerCount = 2; },
      (facts) => { facts.registryAddress = "0.0.0.0"; },
    ]) {
      const facts = completeFacts(mode);
      mutate(facts);
      assert.throws(() => validatePortableDaemonSmokeEvidence(mode, facts), /DAEMON_SMOKE_/);
    }
  }
});

test("only actual Ctrl+C, close 1000 with exact reason, and real daemon exit zero can pass", () => {
  for (const mode of ["success", "oversize"]) {
    for (const mutate of [
      (facts) => { facts.console.daemonExit = null; },
      (facts) => { facts.console.daemonExit = 1; },
      (facts) => { facts.console.helperExit = 1; },
      (facts) => { facts.console.helperSignal = "SIGTERM"; },
      (facts) => { facts.console.ctrlC = null; },
      (facts) => { facts.console.consoleMembers = 3; },
      (facts) => { facts.console.daemonPid = facts.console.helperPid; },
      (facts) => { facts.console.daemonPid = 0; },
      (facts) => { facts.console.invalidConsoleEvidence = true; },
      (facts) => { facts.console.shutdownProblem = 1; },
      (facts) => { facts.console.hostStateBlocked = 1; },
      (facts) => { facts.console.forcedCleanup = 1; },
      (facts) => { facts.console.forcedCleanup = null; },
      (facts) => { delete facts.console.forcedCleanup; },
      (facts) => { facts.console.jobActiveProcesses = 1; },
      (facts) => { facts.console.jobActiveProcesses = null; },
      (facts) => { delete facts.console.jobActiveProcesses; },
      (facts) => { facts.wsClose.code = 1006; },
      (facts) => { facts.wsClose.reason = "normal"; },
    ]) {
      const facts = completeFacts(mode);
      mutate(facts);
      assert.throws(() => validatePortableDaemonSmokeEvidence(mode, facts), /DAEMON_SMOKE_EVIDENCE_INCOMPLETE/);
    }
  }
});

const consoleLines = [
  "HELPER_PID=101", "CHILD_PID=102", "READY=1", "CONSOLE_MEMBERS=2", "CTRL_C=sent",
  "JOB_ACTIVE_PROCESSES=0", "DAEMON_EXIT=0", "SHUTDOWN_PROBLEM=0", "HOST_STATE_BLOCKED=0", "FORCED_CLEANUP=0",
];

test("console parsing requires every observed record, including the final forced-cleanup line", () => {
  for (const mode of ["success", "oversize"]) {
    for (const newline of ["\n", "\r\n"]) {
      const facts = completeFacts(mode);
      Object.assign(facts.console, parsePortableDaemonConsoleEvidence(consoleLines.join(newline) + newline));
      assert.doesNotThrow(() => validatePortableDaemonSmokeEvidence(mode, facts));
    }
    for (const missing of consoleLines) {
      const output = consoleLines.filter((line) => line !== missing).join("\n") + "\n";
      const parsed = parsePortableDaemonConsoleEvidence(output);
      assert.equal(parsed.invalidConsoleEvidence, true, missing);
      if (missing === "FORCED_CLEANUP=0") assert.equal(parsed.forcedCleanup, null);
      const facts = completeFacts(mode);
      Object.assign(facts.console, parsed);
      assert.throws(() => validatePortableDaemonSmokeEvidence(mode, facts), /DAEMON_SMOKE_EVIDENCE_INCOMPLETE/);
    }
  }
});

test("console parsing rejects duplicate, malformed, unknown, truncated and oversized records", () => {
  const output = consoleLines.join("\n") + "\n";
  for (const invalid of [
    null, "", output.slice(0, -1), `${output}FORCED_CLEANUP=0\n`, `${output}UNKNOWN=0\n`,
    output.replace("FORCED_CLEANUP=0", "FORCED_CLEANUP=-1"),
    output.replace("FORCED_CLEANUP=0", "FORCED_CLEANUP=0=0"),
    output.replace("CTRL_C=sent", "CTRL_C=Sent"),
    `${output}${"x".repeat(2048)}\n`,
  ]) {
    assert.equal(parsePortableDaemonConsoleEvidence(invalid).invalidConsoleEvidence, true);
  }
});

async function invokeSmokeCli(args, environment = {}) {
  const child = spawn(process.execPath, [
    ...(process.versions.bun ? ["--no-install", "--no-env-file"] : []), script, ...args,
  ], {
    env: { SystemRoot: "C:\\Windows", WINDIR: "C:\\Windows", BUN_RUNTIME_TRANSPILER_CACHE_PATH: "0", ...environment },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (chunk) => { stdout += chunk; });
  child.stderr.on("data", (chunk) => { stderr += chunk; });
  const [code] = await once(child, "close");
  assert.equal(stderr, "");
  const lines = stdout.trim().split(/\r?\n/);
  assert.equal(lines.length, 1);
  return { code, receipt: JSON.parse(lines[0]), stdout };
}

test("direct invocation requires explicit opt-in and refuses service claims before filesystem side effects", async () => {
  const temporary = await mkdtemp(join(tmpdir(), "portable-daemon-entry-"));
  try {
    const scratch = join(temporary, "state");
    await mkdir(scratch);
    for (const environment of [
      {}, { GJC_PORTABLE_CHECKOUT_TEST: "0" }, { GJC_PORTABLE_CHECKOUT_TEST: "true" },
      { GJC_PORTABLE_CHECKOUT_TEST: "1", GJC_REMOTE_SERVICE_COMPONENT: "daemon" },
      { GJC_PORTABLE_CHECKOUT_TEST: "1", GJC_REMOTE_SERVICE_COMPONENT: "" },
      { GJC_PORTABLE_CHECKOUT_TEST: "1", gjc_remote_service_component: "bot" },
    ]) {
      // Payload deliberately does not exist: these guards must precede path
      // inspection, scratch leases, ACL subprocesses and listeners on all OSes.
      const { code, receipt, stdout } = await invokeSmokeCli([join(temporary, "missing-payload"), scratch, "success", "entry-unit"], environment);
      assert.equal(code, 1);
      assert.equal(receipt.status, "BLOCKED");
      assert.equal(receipt.passed, false);
      assert.equal(receipt.errorCode, Object.keys(environment).some((key) => key.toUpperCase() === "GJC_REMOTE_SERVICE_COMPONENT") ?
        "DAEMON_SMOKE_SERVICE_ENVIRONMENT_REFUSED" : "DAEMON_SMOKE_OPT_IN_REQUIRED");
      assert.equal(receipt.facts.peerCount, 0);
      assert.equal(receipt.facts.http, null);
      assert.equal(receipt.facts.console.forcedCleanup, null);
      assert.equal(receipt.facts.console.jobActiveProcesses, null);
      assert.deepEqual(await readdir(scratch), []);
      assert.equal(stdout.includes(temporary), false);
    }
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
});

test("missing runtime/platform blocks without touching scratch or machine-wide state", { skip: Boolean(process.versions.bun) }, async () => {
  const temporary = await mkdtemp(join(tmpdir(), "portable-daemon-unit-"));
  try {
    const scratch = join(temporary, "state");
    await mkdir(scratch);
    const { receipt: result } = await invokeSmokeCli([join(temporary, "payload"), scratch, "success", "blocked-unit"], { GJC_PORTABLE_CHECKOUT_TEST: "1" });
    assert.equal(result.status, "BLOCKED");
    assert.equal(result.passed, false);
    assert.equal(result.errorCode, "WINDOWS_X64_BUNDLED_BUN_REQUIRED");
    assert.deepEqual(await readdir(scratch), []);
    assert.equal(JSON.stringify(result).includes(temporary), false);
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
});

test("fixed CLI refuses extra/missing arguments with exactly one path-free receipt", async () => {
  const { code, receipt, stdout } = await invokeSmokeCli([]);
  assert.equal(code, 1);
  assert.equal(receipt.status, "BLOCKED");
  assert.equal(receipt.errorCode, "INVALID_DAEMON_SMOKE_OPTIONS");
  assert.equal(receipt.evidenceClass, "portable-checkout-local-loopback-fixture");
  assert.equal(stdout.includes(script), false);
});

test("repo-owned harness is fixed-target, dedicated-console and fail-closed on forced cleanup", async () => {
  const source = PORTABLE_DAEMON_CONSOLE_SOURCE;
  assert.match(source, /args\.Length != 2/);
  assert.match(source, /Path\.Combine\(args\[0\], @"runtime\\bun\.exe"\)/);
  assert.match(source, /--no-install --no-env-file/);
  assert.match(source, /members != 2/);
  assert.match(source, /Array\.IndexOf\(ids, child\.processId\)/);
  assert.match(source, /GenerateConsoleCtrlEvent\(0, 0\)/);
  assert.match(source, /WaitForSingleObject\(child\.process, 15000\)/);
  assert.match(source, /DAEMON_EXIT=/);
  assert.match(source, /FORCED_CLEANUP=/);
  assert.match(source, /struct BasicAccountingInformation/);
  assert.match(source, /QueryInformationJobObject\(job, 1, out accounting, size, out returned\)/);
  assert.match(source, /returned != size\) return false/);
  assert.match(source, /accounting\.activeProcesses == 0 && WaitForSingleObject\(process, 0\) == 0/);
  assert.match(source, /JOB_ACTIVE_PROCESSES=0/);
  assert.match(source, /if \(child\.process != IntPtr\.Zero && !jobDrained\) \{\s+forced = true;/);
  assert.match(source, /TerminateJobObject\(job, 1\)/);
  assert.match(source, /!EmptyJob\(job, child\.process, 2000\)/);
  assert.match(source, /Task\.WaitAll\(new \[\] \{ outTask, errTask \}, 1000\)/);
  assert.ok(source.indexOf("JOB_ACTIVE_PROCESSES=0") < source.indexOf("return daemonExit == 0"));
  assert.ok(source.indexOf("JOB_ACTIVE_PROCESSES=0") < source.indexOf("CloseHandle(job)"));
  assert.doesNotMatch(source, /cmd\.exe|powershell|UseShellExecute = true|runas|Process\.GetProcesses/);
  const scriptSource = await readFile(script, "utf8");
  assert.match(scriptSource, /sourceSha256/);
  assert.match(scriptSource, /executableSha256/);
  assert.match(scriptSource, /TakeOwnership/);
  assert.match(scriptSource, /InheritOnly/);
  assert.match(scriptSource, /const ACL_CHECK = String\.raw`\$ErrorActionPreference = 'Stop'\s+(?:#[^\n]*\s+)?\$ProgressPreference = 'SilentlyContinue'\s+try \{/);
  assert.match(scriptSource, /child\.stderr\.on\("data", \(\) => \{ invalidOutput = true; \}\)/);
  assert.match(scriptSource, /"\.agent"/);
  assert.match(scriptSource, /"\.clinerules"/);
  assert.match(scriptSource, /await deadline\(provider\.close\(\), 5_000, "PROVIDER_CLEANUP_TIMEOUT"\)/);
  assert.match(scriptSource, /receipt\.errorCode \?\?= "PROVIDER_CLEANUP_FAILED"/);
  assert.ok(scriptSource.indexOf("await deadline(provider.close()") < scriptSource.indexOf('receipt.status = "PASS"'));
  assert.doesNotMatch(scriptSource, /mock\.module|--preload|\.\.\.process\.env|Set-Acl|Add-Type|csc\.exe/);
});

test("startup helper-loss defense associates the job and restricts inheritance before resume (source contract)", () => {
  const source = PORTABLE_DAEMON_CONSOLE_SOURCE;
  assert.match(source, /PROC_THREAD_ATTRIBUTE_JOB_LIST = 0x0002000D/);
  assert.match(source, /PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002/);
  assert.match(source, /CREATE_SUSPENDED = 0x00000004/);
  assert.match(source, /EXTENDED_STARTUPINFO_PRESENT = 0x00080000/);
  assert.match(source, /CreateJobObject\(IntPtr\.Zero, null\)/);
  assert.match(source, /limits\.basic\.flags = 0x2000/);
  assert.match(source, /InitializeProcThreadAttributeList\(IntPtr\.Zero, 2, 0, ref attributeSize\)/);
  assert.match(source, /Marshal\.WriteIntPtr\(jobList, job\)/);
  assert.match(source, /Marshal\.AllocHGlobal\(3 \* IntPtr\.Size\)/);
  assert.match(source, /Marshal\.WriteIntPtr\(handleList, 0, inRead\.DangerousGetHandle\(\)\)/);
  assert.match(source, /Marshal\.WriteIntPtr\(handleList, IntPtr\.Size, outWrite\.DangerousGetHandle\(\)\)/);
  assert.match(source, /Marshal\.WriteIntPtr\(handleList, 2 \* IntPtr\.Size, errWrite\.DangerousGetHandle\(\)\)/);
  assert.match(source, /start\.startup\.flags = 0x100/);
  assert.match(source, /SetHandleInformation\(outRead, 1, 0\)/);
  assert.match(source, /SetHandleInformation\(errRead, 1, 0\)/);
  assert.match(source, /inWrite\.Dispose\(\)/);
  assert.match(source, /EXTENDED_STARTUPINFO_PRESENT \| CREATE_SUSPENDED, IntPtr\.Zero, work, ref start, out child\)/);
  assert.match(source, /initial\.activeProcesses != 1 \|\| initial\.totalProcesses != 1/);
  assert.match(source, /if \(ResumeThread\(child\.thread\) != 1\) return 6/);
  const ordered = [
    "!SetInformationJobObject(job, 9", "new UIntPtr(PROC_THREAD_ATTRIBUTE_JOB_LIST), jobList",
    "new UIntPtr(PROC_THREAD_ATTRIBUTE_HANDLE_LIST), handleList", "if (!CreateProcessW(runtime",
    "!IsProcessInJob(child.process, job, out member)", "if (ResumeThread(child.thread)", 'output.WriteLine("READY=1")',
  ].map((marker) => source.indexOf(marker));
  assert.ok(ordered.every((index) => index >= 0));
  assert.deepEqual(ordered, [...ordered].sort((a, b) => a - b));
  assert.doesNotMatch(source, /AssignProcessToJobObject|Process\.Start|Process\.GetProcessById|Marshal\.WriteIntPtr\(handleList[^\n]*\bjob\b/);
  assert.doesNotMatch(source, /using var|nameof\(|\$"|async Task Main/);
});

test("harness rejects the real pool shutdown diagnostics, including exit-zero disposal timeouts", async () => {
  const poolSource = await readFile(new URL("../../daemon/src/session-pool.js", import.meta.url), "utf8");
  for (const marker of [
    "SessionPool: shutdown session disposal timed out", "SessionPool: session creation wait timed out",
    "Failed to dispose GJC SDK sessions", "SessionPool: containment hold release failed",
    "SessionPool: late-created session disposal timed out", "SessionPool: managed replacement session disposal timed out",
    "SessionPool: managed replacement session disposal failed",
  ]) {
    assert.ok(poolSource.includes(marker), `pool diagnostic changed: ${marker}`);
    assert.ok(PORTABLE_DAEMON_CONSOLE_SOURCE.includes(JSON.stringify(marker)), `harness must reject: ${marker}`);
  }
  assert.ok(poolSource.includes("SessionPool: failed to dispose ${context} session"));
  assert.ok(PORTABLE_DAEMON_CONSOLE_SOURCE.includes('"SessionPool: failed to dispose shutdown session"'));
  assert.match(PORTABLE_DAEMON_CONSOLE_SOURCE, /facts\.problem = true/);
  assert.match(PORTABLE_DAEMON_CONSOLE_SOURCE, /daemonExit == 0 && !stdout\.problem && !stderr\.problem/);
});

function envelope(byteLength = 150_000) {
  const body = {
    model: "offline", stream: true,
    messages: [
      { role: "user", content: [{ type: "text", text: "Reply with exactly ZIP_LOOPBACK_OK" }] },
      { role: "user", content: [{ type: "text", text: "Fixed SDK workspace context" }] },
    ],
    system: "",
  };
  const overhead = Buffer.byteLength(JSON.stringify(body));
  body.system = "x".repeat(byteLength - overhead);
  const bytes = Buffer.from(JSON.stringify(body));
  assert.equal(bytes.length, byteLength);
  return bytes;
}

function send(port, bytes, { path = "/v1/messages", method = "POST", headers = {} } = {}) {
  return new Promise((resolveResponse, reject) => {
    const outgoing = request({ hostname: "127.0.0.1", port, path, method, agent: false,
      headers: { "content-type": "application/json", "content-length": bytes.length, ...headers } }, (incoming) => {
      let text = "";
      incoming.on("data", (chunk) => { text += chunk; });
      incoming.once("error", reject);
      incoming.once("end", () => resolveResponse({ status: incoming.statusCode, text }));
    });
    outgoing.setTimeout(5000, () => outgoing.destroy(new Error("fixture HTTP deadline")));
    outgoing.once("error", reject);
    outgoing.end(bytes);
  });
}

async function withFixtureBun(serve, exercise) {
  const original = Object.getOwnPropertyDescriptor(globalThis, "Bun");
  Object.defineProperty(globalThis, "Bun", { configurable: true, value: { serve } });
  try { await exercise(); }
  finally {
    if (original) Object.defineProperty(globalThis, "Bun", original);
    else delete globalThis.Bun;
  }
}

test("provider cleanup waits for both stop completions (synthetic lifecycle, not Bun/daemon evidence)", { skip: Boolean(process.versions.bun) }, async () => {
  let finishTarget;
  let finishMeter;
  const calls = [];
  const targetStop = new Promise((resolveStop) => { finishTarget = resolveStop; });
  const meterStop = new Promise((resolveStop) => { finishMeter = resolveStop; });
  const servers = [
    { hostname: "127.0.0.1", port: 1, stop(force) { calls.push(["target", force]); return targetStop; } },
    { hostname: "127.0.0.1", port: 2, stop(force) { calls.push(["meter", force]); return meterStop; } },
  ];
  await withFixtureBun(() => servers.shift(), async () => {
    const provider = await createPortableDaemonProvider("success");
    let completed = false;
    const closing = provider.close().then(() => { completed = true; });
    try {
      await new Promise((resolveTurn) => setImmediate(resolveTurn));
      assert.deepEqual(calls, [["meter", true], ["target", true]]);
      assert.equal(completed, false);
      finishMeter();
      await new Promise((resolveTurn) => setImmediate(resolveTurn));
      assert.equal(completed, false);
      finishTarget();
      await closing;
      assert.equal(completed, true);
    } finally {
      finishTarget(); finishMeter();
      await closing;
    }
  });
});

test("sync and async provider-stop failures still await the other server and reject cleanup", { skip: Boolean(process.versions.bun) }, async () => {
  for (const kind of ["sync", "async"]) {
    let finishTarget;
    const targetStop = new Promise((resolveStop) => { finishTarget = resolveStop; });
    const calls = [];
    const servers = [
      { hostname: "127.0.0.1", port: 1, stop(force) { calls.push(["target", force]); return targetStop; } },
      { hostname: "127.0.0.1", port: 2, stop(force) {
        calls.push(["meter", force]);
        if (kind === "sync") throw new Error("fixture stop failure");
        return Promise.reject(new Error("fixture stop failure"));
      } },
    ];
    await withFixtureBun(() => servers.shift(), async () => {
      const provider = await createPortableDaemonProvider("success");
      let completed = false;
      const closing = provider.close();
      void closing.then(() => { completed = true; }, () => { completed = true; });
      const rejected = assert.rejects(closing, /PROVIDER_CLEANUP_FAILED/);
      try {
        await new Promise((resolveTurn) => setImmediate(resolveTurn));
        assert.deepEqual(calls, [["meter", true], ["target", true]]);
        assert.equal(completed, false);
        finishTarget();
        await rejected;
        assert.equal(completed, true);
      } finally {
        finishTarget();
        await rejected;
      }
    });
  }
});

test("partial provider construction waits for stop completion and propagates cleanup failure", { skip: Boolean(process.versions.bun) }, async () => {
  for (const cleanupFails of [false, true]) {
    let finishStop;
    let stopCalls = 0;
    let serveCalls = 0;
    const stopping = new Promise((resolveStop, rejectStop) => {
      finishStop = () => cleanupFails ? rejectStop(new Error("fixture stop failure")) : resolveStop();
    });
    await withFixtureBun(() => {
      serveCalls += 1;
      if (serveCalls !== 1) throw new Error("fixture initialization failure");
      return { hostname: "127.0.0.1", port: 1, stop(force) { assert.equal(force, true); stopCalls += 1; return stopping; } };
    }, async () => {
      let completed = false;
      const creating = createPortableDaemonProvider("success");
      void creating.then(() => { completed = true; }, () => { completed = true; });
      const rejected = assert.rejects(creating, cleanupFails ? /PROVIDER_CLEANUP_FAILED/ : /fixture initialization failure/);
      try {
        await new Promise((resolveTurn) => setImmediate(resolveTurn));
        assert.equal(stopCalls, 1);
        assert.equal(completed, false);
        finishStop();
        await rejected;
        assert.equal(completed, true);
      } finally {
        finishStop();
        await rejected;
      }
    });
  }
});

test("partial provider cleanup has a five-second deadline rather than waiting forever", { skip: Boolean(process.versions.bun) }, async (t) => {
  const schedule = globalThis.setTimeout;
  let expire;
  t.mock.method(globalThis, "setTimeout", (callback, milliseconds, ...args) => {
    assert.equal(milliseconds, 5_000);
    expire = () => callback(...args);
    return schedule(callback, milliseconds, ...args);
  });
  let finishStop;
  const stopping = new Promise((resolveStop) => { finishStop = resolveStop; });
  let serveCalls = 0;
  await withFixtureBun(() => {
    serveCalls += 1;
    if (serveCalls !== 1) throw new Error("fixture initialization failure");
    return { hostname: "127.0.0.1", port: 1, stop() { return stopping; } };
  }, async () => {
    const rejected = assert.rejects(createPortableDaemonProvider("success"), /PROVIDER_CLEANUP_FAILED/);
    try {
      assert.equal(typeof expire, "function");
      expire();
      await rejected;
    } finally {
      finishStop();
      await rejected;
    }
  });
});

for (const mode of ["success", "oversize"]) {
  test(`${mode}: actual Bun HTTP boundary and body-byte correlation (synthetic envelope, not daemon evidence)`, { skip: !process.versions.bun || !globalThis.Bun?.serve }, async () => {
    const provider = await createPortableDaemonProvider(mode);
    try {
      const bytes = envelope();
      const response = await send(provider.port, bytes, { headers: { authorization: "Bearer N/A" } });
      const facts = provider.facts;
      assert.equal(response.status, mode === "success" ? 200 : 413);
      assert.equal(facts.httpStatus, response.status);
      assert.equal(facts.sdkRequestBytes, bytes.length);
      assert.equal(facts.senderDeclaredBytes, bytes.length);
      assert.equal(facts.sentBytes, bytes.length);
      assert.equal(facts.requestMatched, true);
      assert.equal(facts.meterRequests, 1);
      assert.equal(facts.outboundRequests, 1);
      assert.equal(facts.providerHandlerCalls, mode === "success" ? 1 : 0);
      assert.equal(facts.receiverBytes, mode === "success" ? bytes.length : null);
      assert.equal(facts.unexpectedRequest, false);
      if (mode === "success") {
        assert.match(response.text, /ZIP_LOOPBACK_OK/);
        assert.doesNotMatch(response.text, /tool_use|tool_call/);
      }
      const serialized = JSON.stringify(facts);
      assert.doesNotMatch(serialized, /Bearer|N\/A|Reply with|"body"|"headers"|sha256/);
    } finally {
      await provider.close();
    }
  });
}

test("provider rejects alternate routes, authentication, prompts, non-text input and replay", { skip: !process.versions.bun || !globalThis.Bun?.serve }, async () => {
  for (const change of [
    { path: "/v1/other" }, { path: "/v1/messages?upstream=outside" }, { method: "PUT" },
    { headers: { authorization: "Bearer test-not-permitted" } },
    { headers: { "x-api-key": "test-not-permitted" } },
    { headers: { cookie: "test-not-permitted" } },
    { headers: { "proxy-authorization": "test-not-permitted" } },
    { bytes: Buffer.from(JSON.stringify({ model: "offline", stream: true, messages: [{ role: "user", content: "another prompt" }] })) },
    { bytes: Buffer.from(JSON.stringify({ model: "offline", stream: true, messages: [{ role: "user", content: [{ type: "image", source: {} }] }] })) },
  ]) {
    const provider = await createPortableDaemonProvider("success");
    try {
      assert.equal((await send(provider.port, change.bytes ?? envelope(), change)).status, 400);
      assert.equal(provider.facts.outboundRequests, 0);
      assert.equal(provider.facts.providerHandlerCalls, 0);
      assert.equal(provider.facts.unexpectedRequest, true);
    } finally {
      await provider.close();
    }
  }
  const provider = await createPortableDaemonProvider("success");
  try {
    assert.equal((await send(provider.port, envelope())).status, 200);
    assert.equal((await send(provider.port, envelope())).status, 400);
    assert.equal(provider.facts.outboundRequests, 1);
    assert.equal(provider.facts.providerHandlerCalls, 1);
    assert.equal(provider.facts.unexpectedRequest, true);
  } finally {
    await provider.close();
  }
});
