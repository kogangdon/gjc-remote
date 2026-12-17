import { fork, spawnSync } from 'node:child_process';
import { readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseStrictJsonBytes } from '../shared/strict-json.js';
import { runLinuxStatusGate } from './linux-status-gate.mjs';

// GJC v0.22.4 HookAPI: agent_end cannot veto termination. A followUp requests
// another turn; only the fresh host controller supplies an acceptance verdict.
// Use explicit trusted hook registration; this module never installs hooks.
// /linux-status-gate enable {"absentDistro":"gjc-issue240-ubuntu","checkout":"/opt/gjc-remote","nodePath":"/opt/node/bin/node","managedScenario":"running","disposableFixtures":true}
// Add managedDistro AND managedUnitSha256 for managed acceptance. Without both,
// an absent failure can CONTINUE, but an absent pass must BLOCK, never COMPLETE.
// /linux-status-gate disable resets; /linux-status-gate status never runs a check.
const self = fileURLToPath(import.meta.url);
const project = path.dirname(path.dirname(self));
const name = 'linux-status-gate';
const sha = /^[0-9a-f]{40}$/;
const codePattern = /^[A-Z][A-Z0-9_]{0,95}$/;
const fail = code => { throw Object.assign(new Error(code), { code }); };
const blocked = (code, commit = null) => ({ state: 'BLOCKED', commit, code });

function guestPath(value) {
  return typeof value === 'string' && value.length <= 1024 && value !== '/' &&
    /^\/[A-Za-z0-9._/-]+$/.test(value) && !value.endsWith('/') && path.posix.normalize(value) === value;
}

export function parseGateConfig(json) {
  let config;
  try { config = parseStrictJsonBytes(Buffer.from(json), { maxBytes: 8192, maxDepth: 2, maxNodes: 24 }); }
  catch { fail('INVALID_GATE_CONFIG'); }
  const required = ['absentDistro', 'checkout', 'nodePath', 'managedScenario', 'disposableFixtures'];
  const managed = ['managedDistro', 'managedUnitSha256'];
  if (!config || typeof config !== 'object' || Array.isArray(config) ||
      !required.every(k => Object.hasOwn(config, k)) ||
      Object.keys(config).some(k => ![...required, ...managed].includes(k)) ||
      managed.some(k => Object.hasOwn(config, k)) !== managed.every(k => Object.hasOwn(config, k)) ||
      config.disposableFixtures !== true || !guestPath(config.checkout) || !guestPath(config.nodePath) ||
      !['running', 'stopped'].includes(config.managedScenario)) fail('INVALID_GATE_CONFIG');
  const distro = value => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(value);
  if (!distro(config.absentDistro) || (Object.hasOwn(config, 'managedDistro') &&
      (!distro(config.managedDistro) || config.managedDistro.toLowerCase() === config.absentDistro.toLowerCase() ||
       typeof config.managedUnitSha256 !== 'string' || !/^[0-9a-f]{64}$/.test(config.managedUnitSha256)))) fail('INVALID_GATE_CONFIG');
  // disposableFixtures is an operator acknowledgement, not attestation by name.
  const { disposableFixtures: _acknowledgement, ...request } = config;
  return request;
}

function inspectProject(cwd) {
  if (typeof cwd !== 'string' || !path.isAbsolute(cwd)) fail('WRONG_GATE_PROJECT');
  cwd = realpathSync(cwd);
  const git = args => {
    const r = spawnSync('git', ['--no-optional-locks', '-C', cwd, ...args], {
      encoding: 'utf8', timeout: 2000, maxBuffer: 32768, windowsHide: true, shell: false,
    });
    if (r.error || r.signal || r.status !== 0) fail('GATE_GIT_UNAVAILABLE');
    return r.stdout.trimEnd();
  };
  const root = realpathSync(git(['rev-parse', '--show-toplevel']));
  if (root !== realpathSync(project) || JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8')).name !== 'gjc-remote') fail('WRONG_GATE_PROJECT');
  const worktree = realpathSync(git(['rev-parse', '--absolute-git-dir']));
  const branch = git(['symbolic-ref', '--quiet', 'HEAD']);
  const head = git(['rev-parse', '--verify', 'HEAD^{commit}']);
  if (!branch.startsWith('refs/heads/') || !sha.test(head)) fail('GATE_GIT_UNAVAILABLE');
  return { cwd, root, worktree, branch, head, dirty: git(['status', '--porcelain=v1', '--untracked-files=no']) !== '' };
}

// The controller can be synchronous and exceed the lifecycle hook's 30s limit.
// Run the fixed imported controller in an IPC child, not a shell or user command.
// Trusted host PATH must supply Node; a standalone gjc.exe is not a Node CLI.
// Cancellation/timeout retains the single-flight lease until exit is confirmed.
export function runGateInChild(request, { signal, onBlocked = () => {}, forkProcess = fork,
  setTimer = setTimeout, clearTimer = clearTimeout } = {}) {
  return new Promise(resolve => {
    let child;
    try { child = forkProcess(self, ['--linux-status-gate-worker'], {
      cwd: request.root, execPath: 'node', execArgv: [], stdio: ['ignore', 'ignore', 'ignore', 'ipc'], windowsHide: true,
    }); } catch { resolve(blocked('GATE_WORKER_FAILED')); return; }
    let receipt;
    let failure;
    const stop = code => {
      if (failure) return;
      failure = code;
      if (code !== 'GATE_CANCELLED') onBlocked(blocked(code));
      child.kill();
    };
    const abort = () => stop('GATE_CANCELLED');
    const timer = setTimer(() => stop('GATE_TIMEOUT'), 300000);
    child.on('message', message => {
      if (failure) return;
      if (receipt !== undefined) stop('INVALID_GATE_RESULT');
      else receipt = message;
    });
    child.once('error', () => stop('GATE_WORKER_FAILED'));
    child.once('close', (exit, killedBySignal) => {
      clearTimer(timer);
      signal?.removeEventListener('abort', abort);
      resolve(failure ? blocked(failure) : exit !== 0 || killedBySignal || receipt === undefined ? blocked('GATE_WORKER_FAILED') : receipt);
    });
    signal?.addEventListener('abort', abort, { once: true });
    if (signal?.aborted) abort();
    else {
      try { child.send(request, error => { if (error) stop('GATE_WORKER_FAILED'); }); }
      catch { stop('GATE_WORKER_FAILED'); }
    }
  });
}

function verdict(value, head, config) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || !['COMPLETE', 'CONTINUE', 'BLOCKED'].includes(value.state) ||
      typeof value.code !== 'string' || !codePattern.test(value.code) ||
      (value.commit !== null && (typeof value.commit !== 'string' || !sha.test(value.commit))) ||
      (value.state === 'COMPLETE') !== (value.code === 'OK')) return blocked('INVALID_GATE_RESULT', head);
  if (value.commit !== head && (value.commit !== null || value.state !== 'BLOCKED')) return blocked('STALE_GATE_RESULT', head);
  if (value.state === 'COMPLETE' && !config.managedDistro) return blocked('MANAGED_FIXTURE_REQUIRED', head);
  const checks = [];
  if (value.checks !== undefined) {
    if (!Array.isArray(value.checks) || value.checks.length > 2) return blocked('INVALID_GATE_RESULT', head);
    for (const [index, check] of value.checks.entries()) {
      const fields = ['scenario', 'verdict', 'code', 'cliCode', 'cliExit'];
      if (!check || Object.getPrototypeOf(check) !== Object.prototype || !fields.slice(0, 3).every(k => Object.hasOwn(check, k)) ||
          Object.keys(check).some(k => !fields.includes(k)) ||
          check.scenario !== (index === 0 ? 'absent' : config.managedScenario) || (index === 1 && !config.managedDistro) ||
          !['PASS', 'FAIL', 'BLOCKED'].includes(check.verdict) || typeof check.code !== 'string' || !codePattern.test(check.code) ||
          (check.verdict === 'PASS') !== (check.code === 'OK') ||
          (index < value.checks.length - 1 && check.verdict !== 'PASS') ||
          (Object.hasOwn(check, 'cliCode') && (typeof check.cliCode !== 'string' || !/^SERVICE_[A-Z0-9_]{1,63}$/.test(check.cliCode))) ||
          (Object.hasOwn(check, 'cliExit') && (!Number.isInteger(check.cliExit) || check.cliExit < 0 || check.cliExit > 255)) ||
          (check.verdict === 'PASS' && (Object.hasOwn(check, 'cliCode') || Object.hasOwn(check, 'cliExit')))) return blocked('INVALID_GATE_RESULT', head);
      checks.push({ scenario: check.scenario, verdict: check.verdict, code: check.code,
        ...(Object.hasOwn(check, 'cliCode') ? { cliCode: check.cliCode } : {}),
        ...(Object.hasOwn(check, 'cliExit') ? { cliExit: check.cliExit } : {}) });
    }
  }
  if ((value.state === 'CONTINUE' && (!checks.length || checks.at(-1).verdict !== 'FAIL' || checks.at(-1).code !== value.code)) ||
      (value.state === 'COMPLETE' && (!['schemaVersion', 'kind', 'checks'].every(k => Object.hasOwn(value, k)) ||
        value.schemaVersion !== 1 || value.kind !== 'linux-status-completion-gate' ||
        checks.length !== 2 || checks.some(check => check.verdict !== 'PASS')))) return blocked('INVALID_GATE_RESULT', head);
  return { state: value.state, commit: value.commit, code: value.code, ...(value.checks !== undefined ? { checks } : {}) };
}

export function registerLinuxStatusGate(api, { checker = runGateInChild, inspectScope = inspectProject, platform = process.platform } = {}) {
  let active = null;
  let flight = null;
  const reset = ctx => {
    active = null;
    flight?.controller.abort();
    ctx.ui.setStatus(name, undefined);
  };
  const notice = (ctx, text, type = 'info') => ctx.ui.notify(`Linux status gate: ${text}`, type);
  const scope = ctx => {
    const sessionId = ctx.sessionManager.getSessionId();
    if (typeof sessionId !== 'string' || !sessionId || ctx.sessionManager.getCwd() !== ctx.cwd) fail('GATE_SCOPE_CHANGED');
    return { ...inspectScope(ctx.cwd), sessionId };
  };
  const sameScope = (a, b) => ['sessionId', 'cwd', 'root', 'worktree', 'branch'].every(k => a[k] === b[k]);
  const current = (pin, ctx) => {
    if (active !== pin) return null;
    try {
      const now = scope(ctx);
      if (sameScope(pin.scope, now)) return now;
    } catch { /* A missing/changed project is not permission to run elsewhere. */ }
    reset(ctx);
    return null;
  };
  const publish = (pin, ctx, result) => {
    pin.result = result;
    pin.latched = result.state === 'BLOCKED';
    ctx.ui.setStatus(name, `${result.state} / ${result.code}`);
    try {
      api.sendMessage({ customType: name, display: true, attribution: 'agent', content: JSON.stringify({
        ...result, acceptanceOnly: true,
        instruction: result.state === 'CONTINUE' ? 'Completion is not verified. Address this fresh failure on the pinned branch. A bounded follow-up is requested, not a veto of runtime turn termination.' :
          'Acceptance verdict only; runtime owns turn termination. BLOCKED requires explicit disable/enable after resolving the blocker.',
      }) }, { triggerTurn: result.state === 'CONTINUE', deliverAs: 'followUp' });
    } catch {
      pin.result = { ...blocked('GATE_DELIVERY_FAILED', result.commit), evidence: result };
      pin.latched = true;
      ctx.ui.setStatus(name, 'BLOCKED / GATE_DELIVERY_FAILED');
      notice(ctx, 'BLOCKED / GATE_DELIVERY_FAILED', 'error');
    }
  };
  const finish = (pin, ctx, start, value) => {
    const now = current(pin, ctx);
    if (!now || pin.latched) return;
    if (now.head !== start.head) {
      pin.result = blocked('GATE_HEAD_CHANGED', now.head);
      ctx.ui.setStatus(name, 'BLOCKED / GATE_HEAD_CHANGED; awaiting fresh agent_end');
      return; // Discard stale results, including COMPLETE and follow-up requests.
    }
    let result;
    try { result = verdict(value, start.head, pin.config); }
    catch { result = blocked('INVALID_GATE_RESULT', start.head); }
    if (result.state === 'COMPLETE' && now.dirty) result = blocked('GATE_SOURCE_DIRTY', now.head);
    if (result.state === 'CONTINUE') {
      const reason = pin.lastContinueHead === now.head ? 'GATE_NO_PROGRESS' : pin.followUps >= 3 ? 'GATE_FOLLOWUP_LIMIT' : null;
      if (reason) result = { ...blocked(reason, now.head), evidence: result };
      else { pin.lastContinueHead = now.head; pin.followUps += 1; }
    }
    publish(pin, ctx, result);
  };

  api.registerCommand(name, {
    description: 'Opt-in fresh Linux status acceptance: enable <fixture JSON> | disable | status. Does not veto runtime turn termination.',
    handler: async (args, ctx) => {
      const text = args.trim();
      if (text === 'disable') { reset(ctx); notice(ctx, 'DISABLED'); return; }
      if (text === 'status') {
        const pin = active;
        const now = pin && current(pin, ctx);
        if (now && pin.result?.state === 'COMPLETE' && (pin.result.commit !== now.head || now.dirty)) {
          pin.result = null;
          ctx.ui.setStatus(name, 'STALE (not verified)');
          notice(ctx, 'STALE (not verified); fresh agent_end required');
        } else if (now) notice(ctx, flight && !pin.latched ? 'CHECKING (not complete)' : pin.result ? `${pin.result.state} / ${pin.result.code}` : 'ARMED (not verified)');
        else notice(ctx, 'DISABLED');
        return;
      }
      try {
        if (!text.startsWith('enable ')) fail('GATE_USAGE');
        if (flight) fail('GATE_BUSY');
        if (active) fail('GATE_DISABLE_BEFORE_REARM');
        const config = parseGateConfig(text.slice(7));
        if (platform !== 'win32') fail('WINDOWS_HOST_REQUIRED');
        active = { config, scope: scope(ctx), result: null, followUps: 0, lastContinueHead: null, latched: false };
        ctx.ui.setStatus(name, 'ARMED (not verified)');
        notice(ctx, 'ARMED for this session/cwd/worktree/branch only; disposable fixtures are operator-provisioned. No runtime turn-end veto.');
      } catch (error) {
        notice(ctx, `BLOCKED / ${codePattern.test(error?.code ?? '') ? error.code : 'WRONG_GATE_PROJECT'}`, 'error');
      }
    },
  });
  for (const event of ['session_start', 'session_before_switch', 'session_switch', 'session_before_branch', 'session_branch',
    'session_before_tree', 'session_tree', 'session_context_clear', 'session_shutdown']) api.on(event, (_event, ctx) => reset(ctx));
  api.on('agent_end', (event, ctx) => {
    const pin = active;
    if (!pin) return;
    if (event.stopReason && event.stopReason !== 'completed') { reset(ctx); return; }
    const start = current(pin, ctx);
    if (!start || pin.latched || flight) return;
    const job = { controller: new AbortController(), done: null };
    flight = job;
    ctx.ui.setStatus(name, 'CHECKING (not complete)');
    job.done = Promise.resolve().then(() => {
      if (active !== pin || job.controller.signal.aborted || !current(pin, ctx)) return blocked('GATE_CANCELLED');
      return checker({ root: start.root, ...pin.config }, {
        signal: job.controller.signal,
        onBlocked: value => finish(pin, ctx, start, value),
      });
    }).then(value => finish(pin, ctx, start, value), () => finish(pin, ctx, start, blocked('GATE_CHECK_FAILED', start.head)))
      .finally(() => { if (flight === job) flight = null; });
    // Return immediately: lifecycle timeout/turn termination is runtime-owned.
  });
  // Test seam: awaiting this does not exist on, or change, the HookAPI.
  return { whenIdle: () => flight?.done ?? Promise.resolve() };
}

export default function linuxStatusGate(api) { registerLinuxStatusGate(api); }

if (process.argv[1] && path.resolve(process.argv[1]) === self && process.argv.length === 3 &&
    process.argv[2] === '--linux-status-gate-worker' && typeof process.send === 'function') {
  process.once('message', async request => {
    let result;
    try { result = await runLinuxStatusGate(request); }
    catch { result = blocked('GATE_CHECK_FAILED'); }
    process.send(result, () => process.disconnect());
  });
}
