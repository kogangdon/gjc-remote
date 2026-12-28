import { spawnSync } from 'node:child_process';
import { constants } from 'node:os';
import { TextDecoder, types } from 'node:util';
import { serviceKeyForTarget } from '@gjc-remote/shared/service-lifecycle-envelope';
import { linuxServiceAbsenceArgv } from './service-linux-absence-probe.js';
import {
  LINUX_BOT_JOURNAL_LIMITS, linuxFirstInstallConditionsArgv, linuxFirstInstallShowArgv, linuxServiceUnitName,
} from './service-linux.js';

export const LINUX_FIRST_INSTALL_COMMAND_LIMITS = Object.freeze({
  outputBytes: 64 * 1024,
  argvElementBytes: 4096,
  readDeadlineMs: 5000,
  reloadDeadlineMs: 5000,
  startDeadlineMs: 35_000,
});
// Longer than the 35 seconds after which systemd kills the unit.
const STOP_DEADLINE_MS = 45_000;

const SYSTEMCTL = '/usr/bin/systemctl';
const JOURNALCTL = '/usr/bin/journalctl';
const BUSCTL = '/usr/bin/busctl';
const HOST_ID = 'gjc-first-install-daemon';
const MAX_ID = 0x7fffffff;
const JOURNAL_PREFIX = Object.freeze([
  JOURNALCTL, '--quiet', '--no-pager', '--output=json',
  '--output-fields=_SYSTEMD_UNIT,UNIT,_SYSTEMD_INVOCATION_ID,INVOCATION_ID,_PID',
]);
const ENVIRONMENT = Object.freeze({
  __proto__: null,
  LANG: 'C', LC_ALL: 'C', TZ: 'UTC',
  SYSTEMD_COLORS: '0', SYSTEMD_URLIFY: '0', SYSTEMD_PAGER: '', SYSTEMD_PAGERSECURE: '1',
});
const STDIO = Object.freeze(['ignore', 'pipe', 'pipe']);
const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const ERRNOS = new Set(Object.values(constants.errno));
const PRE_EXEC_ERRORS = new Set([
  'E2BIG', 'EACCES', 'EAGAIN', 'ELOOP', 'EMFILE', 'ENAMETOOLONG', 'ENFILE',
  'ENOENT', 'ENOEXEC', 'ENOMEM', 'ENOTDIR', 'EPERM', 'ETXTBSY',
]);

function refuse(code, operation, reason, writes = 0, ambiguous = false, errno = null) {
  throw Object.assign(new Error('Linux first-install command refused'), {
    name: 'ServiceLinuxInstallCommandError', code, operation, reason, writes, ambiguous, errno,
  });
}

function data(value, keys) {
  if (value === null || typeof value !== 'object' || types.isProxy(value) ||
      Object.getPrototypeOf(value) !== Object.prototype) return null;
  const descriptors = Object.getOwnPropertyDescriptors(value);
  if (Reflect.ownKeys(descriptors).length !== keys.length) return null;
  const result = Object.create(null);
  for (const key of keys) {
    const descriptor = descriptors[key];
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) return null;
    result[key] = descriptor.value;
  }
  return result;
}

function binding(value) {
  const input = data(value, ['generation', 'target']);
  const target = input && data(input.target, ['component', 'hostId']);
  if (!input || typeof input.generation !== 'string' || input.generation.length !== 64 ||
      /[^0-9a-f]/.test(input.generation) || !target || target.component !== 'daemon' ||
      target.hostId !== HOST_ID) {
    refuse('SERVICE_INVALID', 'create_linux_first_install_invoke', 'binding');
  }
  return Object.freeze({
    generation: input.generation,
    unit: linuxServiceUnitName('daemon', serviceKeyForTarget({ component: 'daemon', hostId: HOST_ID })),
  });
}

function snapshotArgv(value) {
  const invalid = () => refuse('SERVICE_INVALID', 'invoke_linux_service_command', 'argv');
  if (!Array.isArray(value) || types.isProxy(value) || Object.getPrototypeOf(value) !== Array.prototype) invalid();
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const length = descriptors.length?.value;
  if (!Number.isSafeInteger(length) || length < 2 || (length > 12 && length !== 18) ||
      Reflect.ownKeys(descriptors).length !== length + 1) invalid();
  const argv = [];
  for (let index = 0; index < length; index += 1) {
    const descriptor = descriptors[index];
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) invalid();
    const argument = descriptor.value;
    if (typeof argument !== 'string' || argument.length === 0 ||
        Buffer.byteLength(argument, 'utf8') > LINUX_FIRST_INSTALL_COMMAND_LIMITS.argvElementBytes ||
        /[\u0000-\u0020\u007f]/.test(argument)) invalid();
    argv.push(argument);
  }
  return Object.freeze(argv);
}

function same(left, right) {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

function cursor(argument, prefix) {
  return argument.startsWith(prefix) && /^[A-Za-z0-9_.:,;+/=-]+$/.test(argument.slice(prefix.length));
}

function positiveId(value) {
  return Number.isSafeInteger(value) && value > 0 && value <= MAX_ID;
}

function journalRead(argv, unit, lines = 257) {
  if ((argv.length !== 9 && argv.length !== 12) ||
      !JOURNAL_PREFIX.every((value, index) => argv[index] === value) ||
      !/^--boot=[0-9a-f]{32}$/.test(argv[5]) || argv[6] !== `--unit=${unit}`) return false;
  if (argv.length === 9) return cursor(argv[7], '--cursor=') && argv[8] === '--lines=+1';
  if (argv[7] !== `_SYSTEMD_UNIT=${unit}` || !/^_SYSTEMD_INVOCATION_ID=[0-9a-f]{32}$/.test(argv[8]) ||
      !/^_PID=[1-9][0-9]{0,9}$/.test(argv[9]) || !positiveId(Number(argv[9].slice(5))) ||
      argv[11] !== `--lines=+${lines}`) return false;
  if (cursor(argv[10], '--after-cursor=')) return true;
  return /^--since=@(0|[1-9][0-9]{0,15})$/.test(argv[10]) &&
    Number.isSafeInteger(Number(argv[10].slice('--since=@'.length)));
}

// The bot has larger limits, and one more query that also returns the messages.
function botJournalRead(argv, unit) {
  if (argv.length === 12 && argv[4] === `${JOURNAL_PREFIX[4]},MESSAGE`) {
    return journalRead([...argv.slice(0, 4), JOURNAL_PREFIX[4], ...argv.slice(5)], unit, LINUX_BOT_JOURNAL_LIMITS.messagePage);
  }
  return journalRead(argv, unit, LINUX_BOT_JOURNAL_LIMITS.records + 1);
}

function ownValue(value, key) {
  if (value === null || typeof value !== 'object' || types.isProxy(value)) return undefined;
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  return descriptor && Object.hasOwn(descriptor, 'value') ? descriptor.value : undefined;
}

function nativeError(value) {
  const rawErrno = ownValue(value, 'errno');
  const errno = Number.isSafeInteger(rawErrno) && rawErrno !== 0 && ERRNOS.has(Math.abs(rawErrno))
    ? Math.abs(rawErrno) : null;
  const code = ownValue(value, 'code');
  return { errno, code: typeof code === 'string' && constants.errno[code] === errno ? code : null };
}

function resultFields(value) {
  if (value === null || typeof value !== 'object' || types.isProxy(value) ||
      Object.getPrototypeOf(value) !== Object.prototype) return null;
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const fields = Object.create(null);
  for (const key of ['pid', 'status', 'signal']) {
    if (!descriptors[key] || !Object.hasOwn(descriptors[key], 'value')) return null;
    fields[key] = descriptors[key].value;
  }
  if (descriptors.error && !Object.hasOwn(descriptors.error, 'value')) return null;
  fields.error = descriptors.error?.value;
  fields.outputFieldsValid = ['stdout', 'stderr'].every((key) => descriptors[key] &&
    Object.hasOwn(descriptors[key], 'value'));
  fields.stdout = descriptors.stdout?.value;
  fields.stderr = descriptors.stderr?.value;
  return fields;
}

function output(fields, limit) {
  if (!fields.outputFieldsValid || !Buffer.isBuffer(fields.stdout) || types.isProxy(fields.stdout) ||
      !Buffer.isBuffer(fields.stderr) || types.isProxy(fields.stderr) ||
      fields.stdout.byteLength + fields.stderr.byteLength > limit) return null;
  try { return { stdout: UTF8.decode(fields.stdout), stderr: UTF8.decode(fields.stderr) }; }
  catch { return null; }
}

function createInvoke(fixed, spawn) {
  const show = linuxFirstInstallShowArgv(fixed.unit);
  const conditions = linuxFirstInstallConditionsArgv(fixed.unit);
  const absence = linuxServiceAbsenceArgv(fixed.unit);
  const boundary = Object.freeze([JOURNALCTL, '-u', fixed.unit, '-b', '-n', '0', '--quiet', '--show-cursor']);
  return Object.freeze(function invoke(argv) {
    if (arguments.length !== 1) refuse('SERVICE_INVALID', 'invoke_linux_service_command', 'argv');
    const command = snapshotArgv(argv);
    let kind;
    if (command.length === 18) {
      if (!same(command, conditions)) refuse('SERVICE_INVALID', 'invoke_linux_service_command', 'command');
      kind = 'read';
    } else if (same(command, show) || same(command, absence) || same(command, boundary)) kind = 'read';
    else if (fixed.bot === true ? botJournalRead(command, fixed.unit) : journalRead(command, fixed.unit)) kind = 'journal';
    else if (same(command, [SYSTEMCTL, 'daemon-reload'])) kind = 'reload';
    else if (same(command, [SYSTEMCTL, 'start', fixed.unit])) kind = 'start';
    else if (fixed.bot === true && same(command, [SYSTEMCTL, 'stop', fixed.unit])) kind = 'stop';
    else if (fixed.bot === true && same(command, [SYSTEMCTL, 'reset-failed', fixed.unit])) kind = 'reset';
    else refuse('SERVICE_INVALID', 'invoke_linux_service_command', 'command');
    const mutating = kind !== 'read' && kind !== 'journal';
    const timeout = !mutating ? LINUX_FIRST_INSTALL_COMMAND_LIMITS.readDeadlineMs
      : kind === 'reload' || kind === 'reset' ? LINUX_FIRST_INSTALL_COMMAND_LIMITS.reloadDeadlineMs
        : kind === 'stop' ? STOP_DEADLINE_MS : LINUX_FIRST_INSTALL_COMMAND_LIMITS.startDeadlineMs;
    const outputBytes = kind === 'journal' && fixed.bot === true ? LINUX_BOT_JOURNAL_LIMITS.bytes
      : LINUX_FIRST_INSTALL_COMMAND_LIMITS.outputBytes;
    let raw;
    try {
      raw = spawn(command[0], Object.freeze(command.slice(1)), Object.freeze({
        cwd: '/', env: ENVIRONMENT, stdio: STDIO, shell: false,
        timeout, killSignal: 'SIGKILL', maxBuffer: outputBytes,
      }));
    } catch (error) {
      refuse('SERVICE_IO_FAILED', 'invoke_linux_service_command', 'spawn', 0, mutating, nativeError(error).errno);
    }
    const fields = resultFields(raw);
    const error = nativeError(fields?.error);
    // An assigned PID alone never establishes that the fixed executable ran.
    const executed = fields !== null && fields.error === undefined && positiveId(fields.pid) &&
      Number.isSafeInteger(fields.status) && fields.status >= 0 && fields.status <= 255 && fields.signal === null;
    const writes = mutating && executed ? 1 : 0;
    if (!executed) {
      const notExecuted = fields !== null && fields.pid === 0 && fields.status === null && fields.signal === null &&
        fields.outputFieldsValid && fields.stdout === null && fields.stderr === null && PRE_EXEC_ERRORS.has(error.code);
      refuse('SERVICE_IO_FAILED', 'invoke_linux_service_command', 'execution', writes,
        mutating && !notExecuted, error.errno);
    }
    const captured = output(fields, outputBytes);
    if (captured === null) refuse('SERVICE_IO_FAILED', 'invoke_linux_service_command', 'output', writes, mutating);
    if (mutating && fields.status !== 0) {
      refuse('SERVICE_IO_FAILED', 'invoke_linux_service_command', 'exit', writes, true);
    }
    return Object.freeze({ code: fields.status, stdout: captured.stdout, stderr: captured.stderr, writes });
  });
}

/**
 * Private post-verification mechanism, not a guest/exec proof. The operator
 * authorizes the independently reviewed generation (NOT just the signed
 * rc.15 application fingerprint), its fixed target, and the protected
 * /opt/gjc-first-install/g003-first-install-v1 closure in the
 * exact gjc-issue240-first-install Linux x64 guest. No request, environment
 * variable, signature made by that generation, or this syntax check admits it.
 *
 * The guest administrator verifies the installed launcher before invoking it
 * and protects the independently reviewed copied controller/runtime
 * closure AND /usr/bin/systemctl, /usr/bin/journalctl and /usr/bin/busctl, all their aliases,
 * ELF interpreters/loaders/libraries and other executable/load dependencies.
 * This includes executable ancestors and manager/bus endpoint selection;
 * path names, root ownership, and hashes taken by this process are not that
 * prior review. Protection persists through command/installer and
 * descriptor retirement. Default packages remain inert; H is not used here.
 *
 * Only the trusted installer supplies { generation, target }; stdin cannot
 * select a binary, unit, environment or executor. Boot/invocation/PID/cursor
 * arguments are private service controller observations; the service controller, not this syntactic
 * dispatcher, binds them to its observed original lineage and journal proof.
 *
 * writes is a per-call count of CONFIRMED effectful command executions, not
 * proof of any manager change, unit publication, or successful daemon start.
 * Unknown dispatch preserves its confirmed lower bound plus ambiguous:true.
 * Native errno is sanitized to a known positive value or null; exception text
 * and failed-command output never escape. Successful bounded output is private
 * service controller input, not a log/receipt. stdout + stderr share one 64 KiB capture
 * bound. There are no retries or cleanup commands. Read-only failure cannot
 * mutate manager state, so its effect count is zero without effect ambiguity.
 *
 * Deadlines SIGKILL only the fixed direct command; they do not cancel a manager
 * job. The external trusted exec closure must also bound descendants/pipe
 * ownership. spawnSync timeout cannot prove retirement of arbitrary code or
 * a task stuck in the kernel, nor does return prove the installer retired.
 */
export function createLinuxFirstInstallInvoke(options) {
  if (arguments.length !== 1) refuse('SERVICE_INVALID', 'create_linux_first_install_invoke', 'binding');
  const fixed = binding(options);
  requireRoot('create_linux_first_install_invoke');
  return createInvoke(fixed, spawnFixedInstallCommand);
}

function requireRoot(operation) {
  if (process.platform !== 'linux' || process.arch !== 'x64' || process.getuid() !== 0 ||
      process.geteuid() !== 0 || process.getgid() !== 0 || process.getegid() !== 0) {
    refuse('SERVICE_ACCESS_DENIED', operation, 'caller');
  }
}

const BOT = Object.freeze({ unit: linuxServiceUnitName('bot', 'bot'), bot: true });

/**
 * The same mechanism for the one bot unit. It takes no option: the unit is fixed,
 * and only this runner can stop a unit or reset its failed state. A stop that times
 * out is ambiguous and is never repeated here.
 */
export function createLinuxBotInvoke() {
  if (arguments.length !== 0) refuse('SERVICE_INVALID', 'create_linux_bot_invoke', 'binding');
  requireRoot('create_linux_bot_invoke');
  return createInvoke(BOT, spawnFixedInstallCommand);
}

// Three literal program identities. Keep the syscall binding out of the
// higher-order validation function; changing a command path now requires a
// reviewed code/closure change as well as a matching argv policy.
function spawnFixedInstallCommand(program, argv, options) {
  if (program === SYSTEMCTL) return spawnSync('/usr/bin/systemctl', argv, options);
  if (program === JOURNALCTL) return spawnSync('/usr/bin/journalctl', argv, options);
  if (program === BUSCTL) return spawnSync('/usr/bin/busctl', argv, options);
  refuse('SERVICE_INVALID', 'invoke_linux_service_command', 'command');
}

// Private controlled-double seam only, not exported by the package or used by
// production admission. A double cannot attest this generation, exec or guest.
export function createLinuxFirstInstallInvokeForTest(options, controlledSpawn) {
  if (arguments.length !== 2 || typeof controlledSpawn !== 'function' || types.isProxy(controlledSpawn) ||
      types.isAsyncFunction(controlledSpawn) || types.isGeneratorFunction(controlledSpawn)) {
    refuse('SERVICE_INVALID', 'create_linux_first_install_invoke', 'test-executor');
  }
  return createInvoke(binding(options), controlledSpawn);
}

/** @internal The same controlled double for the bot runner. */
export function createLinuxBotInvokeForTest(controlledSpawn) {
  return createInvoke(BOT, controlledSpawn);
}
