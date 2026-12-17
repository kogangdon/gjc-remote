import { spawnSync } from 'node:child_process';
import { realpathSync } from 'node:fs';
import { dirname, join, posix, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import { collectInstalledStatusCase, installedStatusCollectionDetails } from './verify-linux-status.mjs';

const self = fileURLToPath(import.meta.url);
const project = dirname(dirname(self));
const guestVerifier = 'scripts/verify-linux-status.mjs';
const sha = /^[0-9a-f]{40}$/;
const codePattern = /^[A-Z][A-Z0-9_]{0,95}$/;
const verdictExit = Object.freeze({ PASS: 0, FAIL: 1, BLOCKED: 2 });
const distro = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const limit = 32 * 1024;
const narrowScope = 'narrow-bot-management-development';
const fail = (code) => { throw new Error(code); };

function guestPath(path) {
  return typeof path === 'string' && path.length <= 1024 && path !== '/' &&
    /^\/[A-Za-z0-9._/-]+$/.test(path) && !path.endsWith('/') && posix.normalize(path) === path &&
    !path.split('/').some(p => p === '.' || p === '..');
}

function hostHead(root) {
  if (realpathSync(root) !== realpathSync(project)) fail('WRONG_GATE_PROJECT');
  const run = (args) => {
    const r = spawnSync('git', ['-C', root, ...args], { encoding: 'utf8', timeout: 5000, maxBuffer: limit, windowsHide: true });
    if (r.error || r.signal || r.status !== 0) fail('HOST_GIT_UNAVAILABLE');
    return r.stdout.trimEnd();
  };
  const head = run(['rev-parse', '--verify', 'HEAD^{commit}']);
  if (!sha.test(head)) fail('INVALID_HOST_HEAD');
  if (run(['ls-files', '-v', '-z']).split('\0').some(row => row && !row.startsWith('H '))) fail('HOST_INDEX_HIDDEN');
  if (run(['status', '--porcelain=v1', '--untracked-files=no'])) fail('HOST_TRACKED_CHANGES');
  if (run(['ls-files', '--others', '--exclude-standard', '--', 'scripts', 'native-control', 'shared'])) fail('HOST_UNTRACKED_SOURCE');
  return head;
}

function guestCase({ checkout, nodePath, managedUnitSha256 }, name, scenario, commit) {
  if (process.platform !== 'win32') fail('WINDOWS_HOST_REQUIRED');
  const exe = join(process.env.SystemRoot, 'System32', 'wsl.exe');
  // Neither checkout nor tester controls the selected user or shell. The two
  // distributions are operator-provisioned and trusted, never inferred from a listing.
  const args = ['--distribution', name, '--user', 'gjc-status-test', '--cd', checkout, '--exec',
    '/usr/bin/env', '-i', 'LC_ALL=C', 'HOME=/home/gjc-status-test', `PATH=${posix.dirname(nodePath)}:/usr/bin:/bin`];
  const run = (cmd, timeout) => spawnSync(exe, [...args, ...cmd], {
    encoding: 'utf8', timeout, maxBuffer: limit, windowsHide: true, shell: false,
  });
  const git = (args) => {
    const r = run(['/usr/bin/git', '--no-optional-locks', '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/dev/null', ...args], 5000);
    if (r.error || r.signal || r.status !== 0) fail('GUEST_CHECKOUT_UNAVAILABLE');
    return r.stdout.trimEnd();
  };
  // Check before evaluating any JS from the guest checkout. Recheck after
  // the command; a retained receipt, another revision, or a dirty source tree cannot pass.
  const checkRevision = () => {
    if (git(['rev-parse', '--show-toplevel']) !== checkout || git(['rev-parse', '--verify', 'HEAD^{commit}']) !== commit) fail('GUEST_REVISION_MISMATCH');
    if (git(['ls-files', '-v', '-z']).split('\0').some(row => row && !row.startsWith('H '))) fail('GUEST_INDEX_HIDDEN');
    if (git(['status', '--porcelain=v1', '--untracked-files=all'])) fail('GUEST_SOURCE_DIRTY');
  };
  const checkFixture = () => {
    checkRevision();
    const node = run(['/usr/bin/readlink', '-e', '--', nodePath], 5000);
    if (node.error || node.signal || node.status !== 0 || node.stdout.trimEnd() !== nodePath) fail('GUEST_NODE_NOT_CANONICAL');
    if (scenario === 'absent') return;
    const path = '/etc/systemd/system/gjc-remote-bot.service';
    const r = run(['/usr/bin/timeout', '-k', '1', '3', '/usr/bin/sha256sum', '--', path], 5000);
    if (r.error || r.signal || r.status !== 0 || r.stdout.trimEnd() !== `${managedUnitSha256}  ${path}`) fail('MANAGED_FIXTURE_IDENTITY_UNVERIFIED');
  };
  checkFixture();
  // Allow both rounds of Git and manager observation as well as the guest's
  // 20s product deadline. The guest must get to terminate its CLI process group.
  const r = run(['/usr/bin/timeout', '-k', '2', '90', nodePath, `${checkout}/${guestVerifier}`, commit, scenario], 95000);
  checkFixture();
  return parseGuestResult(r, commit, scenario);
}

export function parseGuestResult(r, commit, scenario) {
  if (r.error || r.signal || !Number.isInteger(r.status) || r.status < 0 || r.status > 255 || r.stderr !== '') fail('GUEST_VERIFIER_EXECUTION_FAILED');
  let receipt;
  try { receipt = JSON.parse(r.stdout); } catch { fail('INVALID_GUEST_RECEIPT'); }
  const required = ['schemaVersion', 'kind', 'commit', 'scenario', 'verdict', 'code', 'uid'];
  if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt) ||
      !required.every(k => Object.hasOwn(receipt, k)) ||
      Object.keys(receipt).some(k => !required.includes(k) && !['cliExit', 'cliCode'].includes(k)) ||
      ('cliExit' in receipt && (!Number.isInteger(receipt.cliExit) || receipt.cliExit < 0 || receipt.cliExit > 255)) ||
      ('cliCode' in receipt && (typeof receipt.cliCode !== 'string' || !/^SERVICE_[A-Z0-9_]{1,63}$/.test(receipt.cliCode))) ||
      (receipt.verdict === 'PASS' && ('cliCode' in receipt || 'cliExit' in receipt)) ||
      r.stdout !== `${JSON.stringify(receipt)}\n` || receipt.kind !== 'linux-status-verification' ||
      receipt.schemaVersion !== 1 || receipt.commit !== commit || receipt.scenario !== scenario || receipt.uid !== 1000 ||
      !['PASS', 'FAIL', 'BLOCKED'].includes(receipt.verdict) || typeof receipt.code !== 'string' || !codePattern.test(receipt.code) ||
      ((receipt.verdict === 'PASS') !== (receipt.code === 'OK')) || verdictExit[receipt.verdict] !== r.status) fail('INVALID_GUEST_RECEIPT');
  // Do not propagate paths, raw service stdout or other candidate-selected text into a new agent turn.
  return { scenario, verdict: receipt.verdict, code: receipt.code,
    ...(Number.isInteger(receipt.cliExit) ? { cliExit: receipt.cliExit } : {}),
    ...(typeof receipt.cliCode === 'string' && /^SERVICE_[A-Z0-9_]{1,63}$/.test(receipt.cliCode) ? { cliCode: receipt.cliCode } : {}) };
}

// This reducer is shared by the command and the opt-in GJC adapter. It never
// reads a PASS from disk. The callbacks here are for isolated tests, not CLI flags.
export function evaluateGate(config, readHead, executeCase) {
  const checks = [];
  let commit = null;
  const result = (state, code) => ({ schemaVersion: 1, kind: 'linux-status-completion-gate', scope: narrowScope, state, code, commit, checks });
  try {
    const { root, checkout, nodePath, absentDistro, managedDistro, managedScenario, managedUnitSha256 } = config;
    if (!distro.test(absentDistro ?? '') || !guestPath(checkout) || !guestPath(nodePath) || posix.basename(nodePath) !== 'node' ||
        !['running', 'stopped'].includes(managedScenario) ||
        (managedDistro != null && (!distro.test(managedDistro) || managedDistro.toLowerCase() === absentDistro.toLowerCase()))) fail('INVALID_GATE_CONFIG');
    commit = readHead(root);
    const probe = (name, scenario) => {
      const check = executeCase(config, name, scenario, commit);
      checks.push(check);
      if (readHead(root) !== commit) fail('HOST_HEAD_CHANGED');
      if (check.verdict === 'FAIL') return result('CONTINUE', check.code);
      if (check.verdict !== 'PASS') return result('BLOCKED', check.code);
      return null;
    };
    const first = probe(absentDistro, 'absent');
    if (first) return first;
    if (!managedDistro) return result('BLOCKED', 'MANAGED_FIXTURE_REQUIRED');
    if (typeof managedUnitSha256 !== 'string' || !/^[0-9a-f]{64}$/.test(managedUnitSha256)) return result('BLOCKED', 'MANAGED_UNIT_DIGEST_REQUIRED');
    return probe(managedDistro, managedScenario) ?? result('COMPLETE', 'OK');
  } catch (e) {
    return result('BLOCKED', codePattern.test(e?.message ?? '') ? e.message : 'GATE_ENVIRONMENT_ERROR');
  }
}

export function runLinuxStatusGate({ root = project, absentDistro = 'gjc-issue240-ubuntu', managedDistro, checkout, nodePath, managedScenario = 'running', managedUnitSha256 } = {}) {
  return evaluateGate({ root, checkout, nodePath, absentDistro, managedDistro, managedScenario, managedUnitSha256 }, hostHead, guestCase);
}

// Only this call's directly collected observations enter the full reducer.
// Neither serialized PASS rows nor the separate legacy two-row COMPLETE are
// accepted as installed evidence. Supplying expectations never supplies trust:
// the explicit independent interfaces have no default privileged implementation.
export async function runInstalledStatusCases(cases, independent) {
  const cells = ['root', 'management'].flatMap((caller, callerIndex) => ['bot', 'daemon'].flatMap((component, componentIndex) =>
    ['absent', 'running', 'stopped'].map((scenario, stateIndex) => ({
      cell: `M${String(callerIndex * 6 + componentIndex * 3 + stateIndex + 1).padStart(2, '0')}`, caller, component, scenario,
    }))));
  const rows = new Map();
  const errors = [];
  const failures = [];
  let qualification = null;
  let binding = null;
  let daemonTarget = null;
  const callers = new Map();
  if (!Array.isArray(cases) || cases.length > 12) errors.push({ code: 'LINUX_STATUS_CASES_REQUIRED' });
  else {
    for (const input of cases) {
      const row = await collectInstalledStatusCase(input, independent);
      const details = installedStatusCollectionDetails(row);
      // Details exist only for a result produced above, not for input receipts.
      const expected = details?.expected;
      if (!expected) {
        errors.push({ code: row.code });
        continue;
      }
      for (const failure of row.failures) failures.push({ cell: expected.cell, ...failure });
      if (rows.has(expected.cell)) {
        errors.push({ cell: expected.cell, code: 'LINUX_STATUS_DUPLICATE_CELL' });
        continue;
      }
      rows.set(expected.cell, details.check);
      qualification ??= expected.qualification;
      const currentBinding = { roles: expected.roles, hostCredentials: expected.hostCredentials };
      binding ??= currentBinding;
      const previousCaller = callers.get(expected.caller.kind);
      if (!previousCaller) callers.set(expected.caller.kind, expected.caller);
      if (!isDeepStrictEqual(qualification, expected.qualification) || !isDeepStrictEqual(binding, currentBinding) ||
          (previousCaller && !isDeepStrictEqual(previousCaller, expected.caller))) {
        errors.push({ cell: expected.cell, code: 'LINUX_STATUS_QUALIFICATION_MISMATCH' });
      }
      if (expected.target.component === 'daemon') {
        daemonTarget ??= expected.target;
        if (!isDeepStrictEqual(daemonTarget, expected.target)) errors.push({ cell: expected.cell, code: 'LINUX_STATUS_TARGET_MISMATCH' });
      }
    }
  }
  const checks = cells.map((cell) => ({ ...cell, ...(rows.get(cell.cell) ?? {
    attempted: false, verdict: 'BLOCKED', code: 'LINUX_STATUS_CELL_REQUIRED', failures: [],
    missing: [{ code: 'LINUX_STATUS_CELL_REQUIRED' }],
  }) }));
  const missing = [...errors, ...checks.flatMap((check) => check.missing.map((entry) => ({ cell: check.cell, ...entry })))];
  const state = missing.length ? 'BLOCKED' : failures.length ? 'CONTINUE' : 'COMPLETE';
  return { schemaVersion: 1, kind: 'linux-installed-status-matrix', scope: 'root-management-bot-daemon-12-cell',
    state, code: missing[0]?.code ?? failures[0]?.code ?? 'OK',
    commit: qualification?.commit ?? null,
    qualification: qualification ? { profile: qualification.profile, generation: qualification.generation, architecture: qualification.architecture } : null,
    checks, failures, missing };
}

if (process.argv[1] && resolve(process.argv[1]) === self) {
  const [checkout, nodePath, managedDistro, managedScenario, managedUnitSha256] = process.argv.slice(2);
  const gate = process.argv.length > 7 ? { scope: narrowScope, state: 'BLOCKED', code: 'INVALID_GATE_CONFIG' } :
    runLinuxStatusGate({ checkout, nodePath, managedDistro, managedScenario, managedUnitSha256 });
  process.stdout.write(`${JSON.stringify(gate)}\n`);
  process.exitCode = gate.state === 'COMPLETE' ? 0 : gate.state === 'CONTINUE' ? 1 : 2;
}
