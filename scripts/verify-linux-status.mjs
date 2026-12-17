import { spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { access, lstat, readFile, realpath } from 'node:fs/promises';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { fileURLToPath, pathToFileURL } from 'node:url';

const checkoutPath = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const CLI = 'gjc-remote-service';
const CLI_TIMEOUT_MS = 20_000;
const COMMAND_TIMEOUT_MS = 5_000;
const CLI_BYTES = 65_536;
const COMMAND_BYTES = 1_048_576;
const SHA = /^[0-9a-f]{40}$/;
const SCENARIOS = ['absent', 'running', 'stopped'];
const ORACLE_CODES = new Set([
  'LINUX_STATUS_OBSERVATION_FAILED', 'LINUX_STATUS_OBSERVATION_INVALID',
  'LINUX_STATUS_OBSERVATION_LIMIT', 'LINUX_STATUS_EXPECTATION_INVALID',
  'LINUX_STATUS_RECEIPT_INVALID', 'LINUX_STATUS_TARGET_MISMATCH', 'LINUX_STATUS_MISMATCH',
]);
// Deliberately independent of caller input and product serialization code.
const REQUEST = JSON.stringify({
  roles: {
    bot: { kind: 'uid', value: 'uid:1' },
    daemon: { kind: 'uid', value: 'uid:2' },
    management: { kind: 'uid', value: 'uid:1000' },
    recovery: { kind: 'uid', value: 'uid:3' },
    system: { kind: 'uid', value: 'uid:0' },
  },
  schemaVersion: 1,
  target: { component: 'bot' },
});

function failure(code, verdict = 'BLOCKED', details = {}) {
  return Object.assign(new Error(code), { code, verdict, ...details });
}

function safeServiceCode(value) {
  return typeof value === 'string' && value.startsWith('SERVICE_') && value.length > 8 && value.length <= 71 &&
    !/[^A-Z0-9_]/.test(value);
}

export function validateInvocation(argv) {
  if (!Array.isArray(argv) || argv.length !== 2 || typeof argv[0] !== 'string' || argv[0].length !== 40 || !SHA.test(argv[0]) ||
      typeof argv[1] !== 'string' || !SCENARIOS.includes(argv[1])) {
    throw failure('LINUX_STATUS_USAGE');
  }
  return { commit: argv[0], scenario: argv[1] };
}

export function checkGuest(platform, architecture, uid, nodeVersion = process.versions.node) {
  if (platform !== 'linux' || architecture !== 'x64' || uid !== 1000) {
    throw failure('LINUX_STATUS_GUEST_REQUIRED');
  }
  const major = typeof nodeVersion === 'string' ? Number(nodeVersion.split('.')[0]) : NaN;
  if (!Number.isSafeInteger(major) || major < 26) throw failure('LINUX_STATUS_NODE_REQUIRED');
}

export function checkFixtureScenario(actual, expected) {
  if (!SCENARIOS.includes(actual) || actual !== expected) throw failure('LINUX_STATUS_FIXTURE_MISMATCH');
}

function environment(path = '/usr/bin:/bin') {
  // No inherited NODE_OPTIONS, NODE_PATH, LD_*, Git configuration, shell hooks,
  // user HOME, or WSL environment forwarding enters any child process.
  return {
    PATH: path, HOME: '/nonexistent', LANG: 'C', LC_ALL: 'C', TZ: 'UTC',
    GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_ATTR_NOSYSTEM: '1',
    GIT_TERMINAL_PROMPT: '0', GIT_OPTIONAL_LOCKS: '0',
  };
}

function runBounded(executable, args, { cwd, env, input, timeout = COMMAND_TIMEOUT_MS, limit = COMMAND_BYTES }) {
  return new Promise((resolveResult) => {
    let child;
    let timer;
    let settled = false;
    let bytes = 0;
    const stdout = [];
    const stderr = [];
    const finish = (status, signal, error = null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      child?.stdin?.destroy();
      child?.stdout?.destroy();
      child?.stderr?.destroy();
      resolveResult({ status, signal, error, stdout: Buffer.concat(stdout), stderr: Buffer.concat(stderr) });
    };
    const stop = (code) => {
      if (settled) return;
      // A private process group also retires descendants retaining output pipes.
      try { if (child?.pid) process.kill(-child.pid, 'SIGKILL'); } catch {
        try { child?.kill('SIGKILL'); } catch { /* Already failed closed. */ }
      }
      child?.unref();
      finish(null, null, { code });
    };
    try {
      child = spawn(executable, args, {
        cwd, env, shell: false, detached: true,
        stdio: [input === undefined ? 'ignore' : 'pipe', 'pipe', 'pipe'],
      });
      child.once('error', (error) => finish(null, null, error));
      child.once('close', (status, signal) => finish(status, signal));
      const collect = (destination, chunk) => {
        if (settled) return;
        bytes += chunk.length;
        if (bytes > limit) stop('ENOBUFS');
        else destination.push(chunk);
      };
      child.stdout.on('data', (chunk) => collect(stdout, chunk));
      child.stderr.on('data', (chunk) => collect(stderr, chunk));
      child.stdout.on('error', () => stop('EIO'));
      child.stderr.on('error', () => stop('EIO'));
      timer = setTimeout(() => stop('ETIMEDOUT'), timeout);
      if (input !== undefined) {
        child.stdin.on('error', () => stop('EPIPE'));
        child.stdin.end(input);
      }
    } catch {
      stop('EIO');
    }
  });
}

function decode(bytes) {
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
}

async function command(executable, args, cwd) {
  const result = await runBounded(executable, args, { cwd, env: environment() });
  if (result.error || result.signal !== null || result.status !== 0 || result.stderr.length !== 0) {
    throw failure('LINUX_STATUS_PREPARATION_COMMAND');
  }
  try { return decode(result.stdout); }
  catch { throw failure('LINUX_STATUS_PREPARATION_COMMAND'); }
}

function records(text) {
  if (text === '') return [];
  if (!text.endsWith('\0')) throw failure('LINUX_STATUS_CHECKOUT_INVALID');
  return text.slice(0, -1).split('\0');
}

export function validateCheckoutSnapshot(root, expectedCommit, { top, head, index, status }) {
  if (typeof expectedCommit !== 'string' || expectedCommit.length !== 40 || !SHA.test(expectedCommit) ||
      head !== `${expectedCommit}\n`) throw failure('LINUX_STATUS_COMMIT_MISMATCH');
  if (top !== `${root}\n`) throw failure('LINUX_STATUS_CHECKOUT_INVALID');
  const tracked = records(index);
  if (tracked.length === 0 || tracked.some((entry) => !entry.startsWith('H '))) {
    // Reject assume-unchanged and skip-worktree flags, not just visible diffs.
    throw failure('LINUX_STATUS_TRACKED_HIDDEN');
  }
  const required = [
    'scripts/verify-linux-status.mjs', 'scripts/linux-status-oracle.mjs',
    'native-control/package.json', 'native-control/src/service-entrypoint.js', 'shared/package.json',
  ];
  if (required.some((file) => !tracked.includes(`H ${file}`))) throw failure('LINUX_STATUS_CHECKOUT_INVALID');
  for (const entry of records(status)) {
    if (!entry.startsWith('?? ') && !entry.startsWith('!! ')) throw failure('LINUX_STATUS_TRACKED_DIRTY');
    const file = entry.slice(3);
    // These are explicitly outside the source-worktree claim. Everything else,
    // including ignored source, env files and local signing policy, must be absent.
    if (!/^(?:(?:bot\/|daemon\/|native-control\/|shared\/)?node_modules\/|native-control\/build\/)/.test(file) ||
        file.split('/').some((part) => part === '..' || part === '.')) {
      throw failure('LINUX_STATUS_UNTRACKED_SOURCE');
    }
  }
}

async function assertCheckout(root, commit) {
  const git = (args) => command('/usr/bin/git', [
    '--no-optional-locks', '-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false',
    '-c', 'core.untrackedCache=false', '-c', 'core.filemode=true', '-c', 'core.ignoreStat=false',
    '-c', `safe.directory=${root}`, '-C', root, ...args,
  ], root);
  const top = await git(['rev-parse', '--show-toplevel']);
  const head = await git(['rev-parse', '--verify', 'HEAD']);
  const index = await git(['ls-files', '-v', '-z']);
  const status = await git(['status', '--porcelain=v1', '-z', '--untracked-files=all', '--ignored=matching', '--ignore-submodules=none']);
  validateCheckoutSnapshot(root, commit, { top, head, index, status });
}

export function validatePasswd(text) {
  if (typeof text !== 'string' || !text.endsWith('\n') || /[\x00-\x09\x0b-\x1f\x7f]/.test(text)) {
    throw failure('LINUX_STATUS_ROLE_ACCOUNTS');
  }
  const accounts = text.slice(0, -1).split('\n').map((line) => line.split(':'));
  if (accounts.some((fields) => fields.length !== 7 || !/^[A-Za-z_][A-Za-z0-9_.-]*\$?$/.test(fields[0]) ||
      !/^(?:0|[1-9][0-9]*)$/.test(fields[2]) || !/^(?:0|[1-9][0-9]*)$/.test(fields[3]))) {
    throw failure('LINUX_STATUS_ROLE_ACCOUNTS');
  }
  for (const uid of ['1000', '1', '2', '3', '0']) {
    const matches = accounts.filter((fields) => fields[2] === uid);
    if (matches.length !== 1 || accounts.filter((fields) => fields[0] === matches[0][0]).length !== 1 ||
        (uid === '1000' && matches[0][0] !== 'gjc-status-test')) {
      throw failure('LINUX_STATUS_ROLE_ACCOUNTS');
    }
  }
}

export async function checkPackageBin(root) {
  const source = join(root, 'native-control', 'src', 'service-entrypoint.js');
  const manifest = join(root, 'native-control', 'package.json');
  const bin = join(root, 'node_modules', '.bin', CLI);
  try {
    if (await realpath(source) !== source || await realpath(manifest) !== manifest || await realpath(bin) !== source ||
        !(await lstat(source)).isFile() || !(await lstat(manifest)).isFile()) throw failure('LINUX_STATUS_BIN_MISMATCH');
    const pkg = JSON.parse(await readFile(manifest, 'utf8'));
    if (pkg.bin?.[CLI] !== './src/service-entrypoint.js') throw failure('LINUX_STATUS_BIN_MISMATCH');
    await access(bin, constants.X_OK);
  } catch {
    throw failure('LINUX_STATUS_BIN_MISMATCH');
  }
}

export async function cliEnvironment(root) {
  const node = await realpath(process.execPath);
  const nodeDirectory = dirname(node);
  if (join(nodeDirectory, 'node') !== node || /[:\r\n\0]/.test(`${root}${nodeDirectory}`)) {
    throw failure('LINUX_STATUS_NODE_PATH');
  }
  // Put the current interpreter before package .bin so an installed "node"
  // package cannot replace the shebang interpreter, and forbid command shadowing.
  try {
    await lstat(join(nodeDirectory, CLI));
    throw failure('LINUX_STATUS_BIN_SHADOWED');
  } catch (error) {
    if (error.code !== 'ENOENT') throw failure('LINUX_STATUS_BIN_SHADOWED');
  }
  if (await realpath(join(root, 'node_modules', '@gjc-remote', 'shared')) !== join(root, 'shared')) {
    throw failure('LINUX_STATUS_EXTERNAL_MODULES');
  }
  for (let ancestor = dirname(root); ; ancestor = dirname(ancestor)) {
    try {
      await lstat(join(ancestor, 'node_modules'));
      throw failure('LINUX_STATUS_EXTERNAL_MODULES');
    } catch (error) {
      if (error.code !== 'ENOENT') throw failure('LINUX_STATUS_EXTERNAL_MODULES');
    }
    if (dirname(ancestor) === ancestor) break;
  }
  return environment(`${nodeDirectory}:${join(root, 'node_modules', '.bin')}`);
}

function refusalDetails(result) {
  try {
    const value = JSON.parse(decode(result.stdout));
    if (value?.status !== 'refused') return {};
    return {
      ...(Number.isSafeInteger(result.status) && result.status >= 0 ? { cliExit: result.status } : {}),
      ...(safeServiceCode(value.code) ? { cliCode: value.code } : {}),
    };
  } catch { return {}; }
}

function checkCliOutcome(result) {
  const details = refusalDetails(result);
  const refuse = (code, verdict = 'FAIL') => { throw failure(code, verdict, details); };
  if (result.error) {
    if (result.error.code === 'ETIMEDOUT') refuse('LINUX_STATUS_CLI_TIMEOUT');
    if (result.error.code === 'ENOBUFS') refuse('LINUX_STATUS_CLI_OUTPUT_LIMIT');
    refuse('LINUX_STATUS_CLI_UNAVAILABLE', 'BLOCKED');
  }
  if (result.signal !== null) refuse('LINUX_STATUS_CLI_SIGNAL');
  if (result.stdout.length > CLI_BYTES || result.stderr.length > CLI_BYTES) refuse('LINUX_STATUS_CLI_OUTPUT_LIMIT');
  if (result.stderr.length !== 0) refuse('LINUX_STATUS_CLI_STDERR');
  if (Object.hasOwn(details, 'cliCode')) refuse('LINUX_STATUS_CLI_REFUSED');
  if (result.status !== 0) refuse('LINUX_STATUS_CLI_EXIT');
  let envelope;
  try { envelope = JSON.parse(decode(result.stdout)); }
  catch { refuse('LINUX_STATUS_CLI_RECEIPT'); }
  if (envelope?.status === 'refused') refuse('LINUX_STATUS_CLI_REFUSED');
  if (envelope?.status !== 'ok' || envelope.operation !== 'status' || envelope.writes !== 0 || !envelope.receipt) {
    refuse('LINUX_STATUS_CLI_RECEIPT');
  }
  return envelope;
}

// Legacy verifier only: both clock samples and the CLI run in the same guest.
export function checkCliResult(result, beforeMs, afterMs) {
  const envelope = checkCliOutcome(result);
  if (!Number.isSafeInteger(beforeMs) || beforeMs < 0 || !Number.isSafeInteger(afterMs) || afterMs < beforeMs) {
    throw failure('LINUX_STATUS_CLOCK_INVALID', 'BLOCKED');
  }
  const observed = envelope.receipt.observedAtMs;
  if (!Number.isSafeInteger(observed) || observed < beforeMs || observed > afterMs) throw failure('LINUX_STATUS_RECEIPT_STALE', 'FAIL');
}

export function checkVerifierBoundary(platform, uid) {
  if (platform !== 'win32' && (platform !== 'linux' || !Number.isSafeInteger(uid) || uid <= 0)) {
    throw failure('LINUX_STATUS_UNPRIVILEGED_VERIFIER_REQUIRED');
  }
}

const collectedCases = new WeakMap();
const fixedSubject = Object.freeze({ executable: CLI, args: Object.freeze(['status']), cwd: '/', shell: false });
const digest = (bytes) => createHash('sha256').update(bytes).digest('hex');
const safeCode = (value) => typeof value === 'string' && /^[A-Z][A-Z0-9_]{0,95}$/.test(value);
const collectionCodes = new Set([...ORACLE_CODES, ...[
  'UNPRIVILEGED_VERIFIER_REQUIRED', 'ORACLE_UNAVAILABLE', 'INDEPENDENT_INVALID', 'INDEPENDENT_REQUIRED',
  'PROVENANCE_MISMATCH', 'FIXTURE_MISMATCH', 'SUBJECT_INTERFACE_FAILED', 'PROOF_MISMATCH', 'COMMAND_EVIDENCE',
  'WRITES_OBSERVED', 'OBSERVATION_CHANGED', 'CLOCK_INVALID', 'RECEIPT_STALE',
  'CLI_TIMEOUT', 'CLI_OUTPUT_LIMIT', 'CLI_UNAVAILABLE', 'CLI_SIGNAL', 'CLI_STDERR', 'CLI_REFUSED', 'CLI_EXIT', 'CLI_RECEIPT',
].map((code) => `LINUX_STATUS_${code}`)]);
const ownValue = (value, key) => {
  const descriptor = value !== null && typeof value === 'object' ? Object.getOwnPropertyDescriptor(value, key) : null;
  return descriptor && Object.hasOwn(descriptor, 'value') ? descriptor.value : undefined;
};

function capturedResult(value) {
  const result = Object.fromEntries(['status', 'signal', 'error', 'stdout', 'stderr'].map((key) => [key, ownValue(value, key)]));
  if ((result.status !== null && (!Number.isInteger(result.status) || result.status < 0 || result.status > 255)) ||
      (result.signal !== null && (typeof result.signal !== 'string' || !/^SIG[A-Z0-9]{1,16}$/.test(result.signal))) ||
      ![result.stdout, result.stderr].every((bytes) => typeof bytes === 'string' || bytes instanceof Uint8Array) ||
      (result.error !== null && (result.error === undefined || typeof result.error !== 'object'))) {
    throw failure('LINUX_STATUS_SUBJECT_INTERFACE_FAILED');
  }
  const errorCode = ownValue(result.error, 'code');
  const bytes = (value) => Buffer.from(typeof value === 'string' ? value.slice(0, CLI_BYTES + 1) : value.subarray(0, CLI_BYTES + 1)).subarray(0, CLI_BYTES + 1);
  return {
    status: result.status, signal: result.signal,
    error: result.error === null ? null : { code: safeCode(errorCode) ? errorCode : 'EIO' },
    stdout: bytes(result.stdout), stderr: bytes(result.stderr),
    outputLimited: [result.stdout, result.stderr].some((value) => Buffer.byteLength(value) > CLI_BYTES),
  };
}

// Correlation only, not an authentication format. The trusted observation
// adapter must independently bind these exact input/result bytes to the exec.
export function installedStatusResultSha256(result) {
  return digest(JSON.stringify([result.status, result.signal, result.error?.code ?? null,
    digest(result.stdout), digest(result.stderr)]));
}

export function installedStatusCollectionDetails(row) {
  return collectedCases.get(row) ?? null;
}

/**
 * Explicit host/unprivileged collection. There is deliberately no default
 * launcher, observer, issuer, privileged helper or root checkout execution.
 *
 * auditCandidate(expected, context) returns the independently audited installed
 * qualification (including candidate source); observe returns protected OS
 * fixture observations; observeInvocation returns independently authenticated
 * caller/first-exec/G/H-credential and actual command/settlement evidence. These
 * adapters must use already protected read-only interfaces, not the candidate's
 * own claims. Normalizing their data here does not authenticate arbitrary JSON
 * or implement the missing issuer handoff. Missing interfaces are BLOCKED.
 *
 * invokeSubject receives only the fixed by-name subject descriptor, canonical
 * stdin bytes and correlation context. The supplied authorized route alone
 * establishes credentials/admission. No checkout, shell or interpreter is run.
 */
export async function collectInstalledStatusCase(caseData, independent = {}) {
  const collectionId = randomUUID();
  let expected = null;
  const failures = [];
  const missing = [];
  const evidence = { before: null, after: null, invocation: null, result: null, auditBefore: null, auditAfter: null };
  let attempted = false;
  const add = (list, error, fallback) => {
    const entry = { code: collectionCodes.has(error?.code) ? error.code : fallback,
      ...(Number.isInteger(error?.cliExit) && error.cliExit >= 0 && error.cliExit <= 255 ? { cliExit: error.cliExit } : {}),
      ...(safeServiceCode(error?.cliCode) ? { cliCode: error.cliCode } : {}) };
    if (!list.some((item) => isDeepStrictEqual(item, entry))) list.push(Object.freeze(entry));
  };
  const finish = () => {
    const verdict = missing.length ? 'BLOCKED' : failures.length ? 'FAIL' : 'PASS';
    const row = Object.freeze({ cell: expected?.cell ?? null, collectionId, attempted, verdict,
      code: missing[0]?.code ?? failures[0]?.code ?? 'OK', failures: Object.freeze(failures), missing: Object.freeze(missing),
      evidence: Object.freeze(evidence) });
    collectedCases.set(row, Object.freeze({ expected, collectionId,
      check: Object.freeze({ cell: row.cell, attempted, verdict, code: row.code, failures: row.failures, missing: row.missing }) }));
    return row;
  };
  let oracle;
  try {
    // This must precede importing checkout oracle/schema code or calling any
    // supplied interface. A root subject never makes a root verifier safe.
    checkVerifierBoundary(process.platform, typeof process.geteuid === 'function' ? process.geteuid() : null);
    oracle = await import('./linux-status-oracle.mjs');
    expected = oracle.validateInstalledStatusCase(caseData);
  } catch (error) {
    add(missing, error, 'LINUX_STATUS_ORACLE_UNAVAILABLE');
    return finish();
  }
  const interfaces = {};
  for (const name of ['auditCandidate', 'observe', 'invokeSubject', 'observeInvocation']) {
    interfaces[name] = ownValue(independent, name);
    if (typeof interfaces[name] !== 'function') add(missing, null, 'LINUX_STATUS_INDEPENDENT_REQUIRED');
  }
  const context = (phase) => Object.freeze({ collectionId, phase });
  const audit = async (phase) => {
    if (typeof interfaces.auditCandidate !== 'function') return;
    try {
      const value = oracle.snapshotStatusData(await interfaces.auditCandidate(expected, context(phase)));
      evidence[phase === 'before' ? 'auditBefore' : 'auditAfter'] = value;
      if (!isDeepStrictEqual(value, expected.qualification)) throw failure('LINUX_STATUS_PROVENANCE_MISMATCH');
    } catch (error) { add(missing, error, 'LINUX_STATUS_CANDIDATE_AUDIT_UNAVAILABLE'); }
  };
  const observe = async (phase, hadBefore = false) => {
    if (typeof interfaces.observe !== 'function') return null;
    try {
      const value = oracle.snapshotStatusData(await interfaces.observe(expected, context(phase)));
      evidence[phase] = value;
      return oracle.checkInstalledObservation(value, expected, collectionId, phase);
    } catch (error) {
      if (phase === 'after' && hadBefore && error?.code === 'LINUX_STATUS_FIXTURE_MISMATCH') {
        add(failures, null, 'LINUX_STATUS_OBSERVATION_CHANGED');
      } else add(missing, error, 'LINUX_STATUS_OBSERVER_UNAVAILABLE');
      return null;
    }
  };
  await audit('before');
  const before = await observe('before');
  let result;
  let requestSha256 = null;
  let resultSha256 = null;
  if (missing.length === 0) {
    attempted = true;
    const input = oracle.installedStatusRequest(expected);
    requestSha256 = digest(input);
    try {
      result = capturedResult(await interfaces.invokeSubject(fixedSubject, Buffer.from(input), Object.freeze({ expected, collectionId })));
      evidence.result = result;
      resultSha256 = installedStatusResultSha256(result);
      // Guest observedAtMs is not comparable with this host's wall clock.
      // Freshness requires the independent collection/request/result binding below.
      let cliValid = false;
      try { checkCliOutcome(result); cliValid = true; }
      catch (error) { add(error?.verdict === 'BLOCKED' ? missing : failures, error, 'LINUX_STATUS_CLI_RECEIPT'); }
      if (cliValid) {
        try { oracle.verifyInstalledStatus(result.stdout, expected); }
        catch (error) { add(failures, error, 'LINUX_STATUS_RECEIPT_INVALID'); }
      }
    } catch (error) { add(missing, error, 'LINUX_STATUS_SUBJECT_INTERFACE_FAILED'); }
  }
  // Neither a product failure nor a spawn/interface exception skips post
  // observation/audit. Keep independently observed failures even if these fail.
  const after = await observe('after', attempted && before !== null);
  await audit('after');
  if (before && after && !isDeepStrictEqual({ ...before, phase: null }, { ...after, phase: null })) {
    add(failures, null, 'LINUX_STATUS_OBSERVATION_CHANGED');
  }
  if (attempted && typeof interfaces.observeInvocation === 'function') {
    try {
      const value = oracle.snapshotStatusData(await interfaces.observeInvocation(expected,
        Object.freeze({ collectionId, command: fixedSubject, requestSha256, resultSha256 })));
      evidence.invocation = value;
      if (result && before) {
        oracle.checkInstalledInvocation(value, expected, collectionId, fixedSubject, requestSha256, resultSha256, before);
      } else add(missing, null, 'LINUX_STATUS_SUBJECT_INTERFACE_FAILED');
    } catch (error) {
      if (Array.isArray(error?.failures) && Array.isArray(error?.missing)) {
        for (const code of error.failures) add(failures, { code }, 'LINUX_STATUS_COMMAND_EVIDENCE');
        for (const code of error.missing) add(missing, { code }, 'LINUX_STATUS_INDEPENDENT_INVALID');
      } else add(missing, error, 'LINUX_STATUS_INVOCATION_OBSERVER_UNAVAILABLE');
    }
  }
  return finish();
}

function oracleFailure(error, verdict) {
  return failure(ORACLE_CODES.has(error?.code) ? error.code : 'LINUX_STATUS_ORACLE_FAILED', verdict);
}

// Trust limit: the operator must protect this checkout, its Git metadata, Node,
// dependencies, native build outputs and OS throughout execution. Pre/post Git
// checks are source-worktree checks, not compiled-artifact provenance, signing,
// ACL attestation, or protection against a concurrent edit restored between them.
async function verifyLinuxStatus(commit, scenario, uid) {
  checkGuest(process.platform, process.arch, uid);
  let release;
  try { release = await readFile('/proc/sys/kernel/osrelease', 'utf8'); }
  catch { throw failure('LINUX_STATUS_GUEST_REQUIRED'); }
  if (!/microsoft-standard-WSL2/i.test(release)) throw failure('LINUX_STATUS_GUEST_REQUIRED');
  const root = await realpath(checkoutPath);
  if (!isAbsolute(root) || /[:\r\n\0]/.test(root)) throw failure('LINUX_STATUS_CHECKOUT_INVALID');
  await assertCheckout(root, commit);
  validatePasswd(await command('/usr/bin/getent', ['passwd'], root));
  await checkPackageBin(root);
  const env = await cliEnvironment(root);
  let oracle;
  try { oracle = await import('./linux-status-oracle.mjs'); }
  catch { throw failure('LINUX_STATUS_ORACLE_UNAVAILABLE'); }
  let before;
  try { before = await oracle.observeBotUnit(); }
  catch (error) { throw oracleFailure(error, 'BLOCKED'); }
  let actualScenario;
  try { actualScenario = oracle.classifyBotObservation(before); }
  catch (error) { throw oracleFailure(error, 'BLOCKED'); }
  checkFixtureScenario(actualScenario, scenario);

  // Guest-clock freshness only; this is not authenticated event-time evidence.
  const beforeMs = Date.now();
  const result = await runBounded(CLI, ['status'], { cwd: root, env, input: REQUEST, timeout: CLI_TIMEOUT_MS, limit: CLI_BYTES });
  const afterMs = Date.now();

  // Always repeat both independent observations and source/bin assertions after
  // an invocation, including refusals, failed spawns, signals and timeouts.
  let postFailure;
  try {
    const after = await oracle.observeBotUnit();
    if (!isDeepStrictEqual(before, after)) throw failure('LINUX_STATUS_OBSERVATION_CHANGED');
  } catch (error) {
    postFailure = error?.verdict ? error : oracleFailure(error, 'BLOCKED');
  }
  try {
    await assertCheckout(root, commit);
    await checkPackageBin(root);
    if (!isDeepStrictEqual(env, await cliEnvironment(root))) throw failure('LINUX_STATUS_NODE_PATH');
  } catch (error) {
    postFailure ??= error?.verdict ? error : failure('LINUX_STATUS_PREPARATION_FAILED');
  }
  if (postFailure) throw Object.assign(postFailure, refusalDetails(result));
  checkCliResult(result, beforeMs, afterMs);
  try { oracle.verifyBotStatus(result.stdout, before, scenario, process.arch); }
  catch (error) { throw oracleFailure(error, 'FAIL'); }
}

async function main() {
  const uid = typeof process.geteuid === 'function' ? process.geteuid() : null;
  let commit = null;
  let scenario = null;
  let verdict = 'BLOCKED';
  let code = 'LINUX_STATUS_PREPARATION_FAILED';
  const details = {};
  try {
    ({ commit, scenario } = validateInvocation(process.argv.slice(2)));
    await verifyLinuxStatus(commit, scenario, uid);
    verdict = 'PASS';
    code = 'OK';
  } catch (error) {
    if (error?.verdict === 'BLOCKED' || error?.verdict === 'FAIL') {
      verdict = error.verdict;
      code = error.code;
      if (Number.isSafeInteger(error.cliExit) && error.cliExit >= 0) details.cliExit = error.cliExit;
      if (safeServiceCode(error.cliCode)) details.cliCode = error.cliCode;
    }
  }
  process.stdout.write(`${JSON.stringify({ schemaVersion: 1, kind: 'linux-status-verification', commit, scenario, verdict, code, uid, ...details })}\n`);
  process.exitCode = { PASS: 0, FAIL: 1, BLOCKED: 2 }[verdict];
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) await main();
