import { spawnSync } from 'node:child_process';
import { TextDecoder, types } from 'node:util';
import { linuxServiceShowArgv, linuxServiceUnitName } from './service-linux.js';

// Private Linux x64 successor command runner. Unlike the first-install runner
// it admits `stop`, and nothing else beyond `show`, `daemon-reload` and
// `start`. There is no kill, restart, signal or retry verb, no journal or bus
// command, and no way to name another unit. Only the isolated-guest successor
// controller may use it; no request, flag or environment variable selects it.

// The one daemon service key the successor controller is allowed to drive.
export const LINUX_SUCCESSOR_SERVICE_KEY =
  'gjc-first-install-daemon-16ea138cc41a90c78d3a0fbea270c0df7b512cbdfcb441879ec7cca455022134';

// Constants, not configuration. A reached bound fails the invocation; it is
// never retried and never widened.
//  outputBytes     stdout + stderr together; the same 64 KiB the stock service controller
//                  allows for a `show` response, far above any real output.
//  showDeadlineMs / reloadDeadlineMs  local manager reads/reloads finish in
//                  well under a second; 5 s is the stock bound.
//  startDeadlineMs a simple service's start job completes at exec; 35 s is the
//                  stock bound.
//  stopDeadlineMs  the unit's TimeoutStopSec is 35 s, after which the manager
//                  itself kills the control group. 45 s leaves 10 s for the
//                  kill and the stop job report, so a stop that the manager
//                  completes in time is never cut off by this client. When it
//                  does fire, the manager's stop job keeps running; the
//                  caller learns only that the outcome is ambiguous.
export const LINUX_SUCCESSOR_COMMAND_LIMITS = Object.freeze({
  outputBytes: 64 * 1024,
  showDeadlineMs: 5000,
  reloadDeadlineMs: 5000,
  startDeadlineMs: 35_000,
  stopDeadlineMs: 45_000,
});

export const LINUX_SUCCESSOR_UNIT = linuxServiceUnitName('daemon', LINUX_SUCCESSOR_SERVICE_KEY);

const SYSTEMCTL = '/usr/bin/systemctl';
const MAX_ID = 0x7fffffff;
const ENVIRONMENT = Object.freeze({
  __proto__: null,
  LANG: 'C', LC_ALL: 'C', TZ: 'UTC',
  SYSTEMD_COLORS: '0', SYSTEMD_URLIFY: '0', SYSTEMD_PAGER: '', SYSTEMD_PAGERSECURE: '1',
});
const STDIO = Object.freeze(['ignore', 'pipe', 'pipe']);
const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const PRE_EXEC_ERRORS = new Set([
  'E2BIG', 'EACCES', 'EAGAIN', 'ELOOP', 'EMFILE', 'ENAMETOOLONG', 'ENFILE',
  'ENOENT', 'ENOEXEC', 'ENOMEM', 'ENOTDIR', 'EPERM', 'ETXTBSY',
]);

/**
 * The four accepted argv shapes for the fixed unit. Callers pass these
 * (or equal arrays) to the invoke function; nothing else is accepted.
 */
export function linuxSuccessorCommandArgv() {
  return Object.freeze({
    show: linuxServiceShowArgv(LINUX_SUCCESSOR_UNIT),
    reload: Object.freeze([SYSTEMCTL, 'daemon-reload']),
    start: Object.freeze([SYSTEMCTL, 'start', LINUX_SUCCESSOR_UNIT]),
    stop: Object.freeze([SYSTEMCTL, 'stop', LINUX_SUCCESSOR_UNIT]),
  });
}

function refuse(operation, reason, writes = 0, ambiguous = false) {
  throw Object.assign(new Error('Linux successor command refused'), {
    name: 'ServiceLinuxSuccessorCommandError',
    code: 'SERVICE_LINUX_SUCCESSOR_COMMAND_REFUSED',
    operation, reason, writes, ambiguous,
  });
}

function snapshotArgv(value) {
  const invalid = () => refuse('invoke_linux_successor_command', 'argv');
  if (!Array.isArray(value) || types.isProxy(value) || Object.getPrototypeOf(value) !== Array.prototype) invalid();
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const length = descriptors.length?.value;
  if (!Number.isSafeInteger(length) || Reflect.ownKeys(descriptors).length !== length + 1) invalid();
  // Data properties only: a getter or a hole reads as undefined and never matches.
  return Object.freeze(Array.from({ length }, (_, index) => descriptors[index]?.value));
}

function same(left, right) {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

function positiveId(value) {
  return Number.isSafeInteger(value) && value > 0 && value <= MAX_ID;
}

function ownValue(value, key) {
  if (value === null || typeof value !== 'object' || types.isProxy(value)) return undefined;
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  return descriptor && Object.hasOwn(descriptor, 'value') ? descriptor.value : undefined;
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
  fields.stdout = descriptors.stdout?.value;
  fields.stderr = descriptors.stderr?.value;
  return fields;
}

function output(fields) {
  if (!Buffer.isBuffer(fields.stdout) || types.isProxy(fields.stdout) ||
      !Buffer.isBuffer(fields.stderr) || types.isProxy(fields.stderr) ||
      fields.stdout.byteLength + fields.stderr.byteLength > LINUX_SUCCESSOR_COMMAND_LIMITS.outputBytes) return null;
  try { return { stdout: UTF8.decode(fields.stdout), stderr: UTF8.decode(fields.stderr) }; }
  catch { return null; }
}

function createInvoke(spawn) {
  const argvs = linuxSuccessorCommandArgv();
  const kinds = [
    ['show', argvs.show, false, LINUX_SUCCESSOR_COMMAND_LIMITS.showDeadlineMs],
    ['reload', argvs.reload, true, LINUX_SUCCESSOR_COMMAND_LIMITS.reloadDeadlineMs],
    ['start', argvs.start, true, LINUX_SUCCESSOR_COMMAND_LIMITS.startDeadlineMs],
    ['stop', argvs.stop, true, LINUX_SUCCESSOR_COMMAND_LIMITS.stopDeadlineMs],
  ];
  return Object.freeze(async function invoke(argv) {
    if (arguments.length !== 1) refuse('invoke_linux_successor_command', 'argv');
    const command = snapshotArgv(argv);
    const kind = kinds.find((entry) => same(command, entry[1]));
    if (kind === undefined) refuse('invoke_linux_successor_command', 'command');
    const [name, , mutating, timeout] = kind;
    const operation = `invoke_linux_successor_${name}`;
    let raw;
    try {
      raw = spawn(command[0], Object.freeze(command.slice(1)), Object.freeze({
        cwd: '/', env: ENVIRONMENT, stdio: STDIO, shell: false,
        timeout, killSignal: 'SIGKILL', maxBuffer: LINUX_SUCCESSOR_COMMAND_LIMITS.outputBytes,
      }));
    } catch {
      refuse(operation, 'spawn', 0, mutating);
    }
    const fields = resultFields(raw);
    const spawned = fields !== null && positiveId(fields.pid);
    // Only a spawned mutating command can have changed the manager.
    const writes = mutating && spawned ? 1 : 0;
    if (fields === null) refuse(operation, 'execution', writes, mutating);
    if (fields.error !== undefined) {
      const code = ownValue(fields.error, 'code');
      const reason = code === 'ETIMEDOUT' ? 'deadline' : code === 'ENOBUFS' ? 'output' : 'execution';
      const notExecuted = !spawned && fields.status === null && fields.signal === null &&
        fields.stdout === null && fields.stderr === null &&
        PRE_EXEC_ERRORS.has(code);
      refuse(operation, reason, writes, mutating && !notExecuted);
    }
    if (!spawned || !Number.isSafeInteger(fields.status) || fields.status < 0 || fields.status > 255 ||
        fields.signal !== null) refuse(operation, 'execution', writes, mutating);
    const captured = output(fields);
    if (captured === null) refuse(operation, 'output', writes, mutating);
    if (mutating && fields.status !== 0) refuse(operation, 'exit', writes, true);
    return Object.freeze({ code: fields.status, stdout: captured.stdout, stderr: captured.stderr, writes });
  });
}

function binding(options) {
  if (options === null || typeof options !== 'object' || types.isProxy(options) ||
      Object.getPrototypeOf(options) !== Object.prototype ||
      Reflect.ownKeys(options).length !== 1 || ownValue(options, 'unit') !== LINUX_SUCCESSOR_UNIT) {
    refuse('create_linux_successor_invoke', 'binding');
  }
}

// The literal program identity; changing the executable requires a code change.
// The argv has already been matched whole against the allow list.
function spawnFixedCommand(program, argv, options) {
  return spawnSync('/usr/bin/systemctl', argv, options);
}

// Root on Linux x64 with every real and effective id zero. Pure so it is testable.
export function linuxSuccessorCallerAdmitted(caller) {
  return caller.platform === 'linux' && caller.arch === 'x64' &&
    caller.uid === 0 && caller.euid === 0 && caller.gid === 0 && caller.egid === 0;
}

/**
 * Only the isolated-guest successor controller may call this: root on Linux
 * x64, /usr/bin/systemctl and its load dependencies protected by the guest
 * administrator, as for the first-install runner. `writes` counts one for a
 * spawned mutating command, which is a lower bound and never proof of a
 * manager change. A reached bound, a non-zero exit of a mutating command or an
 * unreadable result fails the call with `ambiguous: true` and is never retried.
 * Exception text and command output never escape in an error.
 */
export function createLinuxSuccessorInvoke(options) {
  if (arguments.length !== 1) refuse('create_linux_successor_invoke', 'binding');
  binding(options);
  if (process.platform !== 'linux' || !linuxSuccessorCallerAdmitted({
    platform: process.platform, arch: process.arch, uid: process.getuid(), euid: process.geteuid(),
    gid: process.getgid(), egid: process.getegid(),
  })) refuse('create_linux_successor_invoke', 'caller');
  return createInvoke(spawnFixedCommand);
}

// Private controlled-double seam only; a double cannot attest the guest.
export function createLinuxSuccessorInvokeForTest(options, controlledSpawn) {
  if (arguments.length !== 2 || typeof controlledSpawn !== 'function' || types.isProxy(controlledSpawn) ||
      types.isAsyncFunction(controlledSpawn) || types.isGeneratorFunction(controlledSpawn)) {
    refuse('create_linux_successor_invoke', 'test-executor');
  }
  binding(options);
  return createInvoke(controlledSpawn);
}
