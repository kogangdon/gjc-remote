import assert from 'node:assert/strict';
import { constants } from 'node:os';
import test from 'node:test';
import { serviceKeyForTarget } from '@gjc-remote/shared/service-lifecycle-envelope';
import { linuxServiceAbsenceArgv } from '../src/service-linux-absence-probe.js';
import {
  linuxBotMessagesArgv, linuxFirstInstallConditionsArgv, linuxFirstInstallShowArgv, linuxServiceShowArgv,
} from '../src/service-linux.js';
import {
  createLinuxBotInvoke,
  createLinuxBotInvokeForTest,
  createLinuxFirstInstallInvoke,
  createLinuxFirstInstallInvokeForTest,
  LINUX_FIRST_INSTALL_COMMAND_LIMITS as LIMITS,
} from '../src/service-linux-install-command.js';

// Deterministic unprivileged doubles ONLY: no child process, service manager,
// journal, OS command, guest admission or signed application is exercised.
const GENERATION = 'a'.repeat(64);
const TARGET = Object.freeze({ component: 'daemon', hostId: 'gjc-first-install-daemon' });
const UNIT = `gjc-remote-daemon@${serviceKeyForTarget(TARGET)}.service`;
const SYSTEMCTL = '/usr/bin/systemctl';
const JOURNALCTL = '/usr/bin/journalctl';
const BOOT = 'b'.repeat(32);
const INVOCATION = 'c'.repeat(32);
const CURSOR = 's=123;i=4;b=abcd;m=12;t=34;x=56';
const options = () => ({ generation: GENERATION, target: { ...TARGET } });
const start = () => [SYSTEMCTL, 'start', UNIT];
const reload = () => [SYSTEMCTL, 'daemon-reload'];
const boundary = () => [JOURNALCTL, '-u', UNIT, '-b', '-n', '0', '--quiet', '--show-cursor'];
const journal = () => [JOURNALCTL, '--quiet', '--no-pager', '--output=json',
  '--output-fields=_SYSTEMD_UNIT,UNIT,_SYSTEMD_INVOCATION_ID,INVOCATION_ID,_PID', `--boot=${BOOT}`, `--unit=${UNIT}`];
const availability = () => [...journal(), `--cursor=${CURSOR}`, '--lines=+1'];
const evidence = (cursor = true) => [...journal(), `_SYSTEMD_UNIT=${UNIT}`, `_SYSTEMD_INVOCATION_ID=${INVOCATION}`,
  '_PID=4321', cursor ? `--after-cursor=${CURSOR}` : '--since=@1796972400', '--lines=+257'];
function completed(patch = {}) {
  return { pid: 1234, status: 0, signal: null, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), ...patch };
}
function launchRefused(code = 'ENOENT', patch = {}) {
  return { pid: 0, status: null, signal: null, stdout: null, stderr: null,
    error: Object.assign(new Error('private executable path and diagnostic'), { code, errno: -constants.errno[code] }), ...patch };
}
function harness(result = () => completed()) {
  const calls = [];
  const invoke = createLinuxFirstInstallInvokeForTest(options(), (executable, argv, configuration) => {
    calls.push({ executable, argv, configuration });
    return result(calls.at(-1));
  });
  return { invoke, calls };
}
function refusal(run, { code = 'SERVICE_IO_FAILED', writes = 0, ambiguous = false, errno = null } = {}) {
  assert.throws(run, (error) => {
    assert.equal(error.name, 'ServiceLinuxInstallCommandError');
    assert.equal(error.code, code);
    assert.equal(error.writes, writes);
    assert.equal(error.ambiguous, ambiguous);
    assert.equal(error.errno, errno);
    assert.equal(error.message, 'Linux first-install command refused');
    assert.equal(Object.hasOwn(error, 'cause'), false);
    assert.equal(Object.hasOwn(error, 'stdout'), false);
    assert.equal(Object.hasOwn(error, 'stderr'), false);
    assert.equal(JSON.stringify(error).includes('private'), false);
    return true;
  });
}

test('only exact private service controller/absence queries and the fixed journal read forms are dispatched', () => {
  const runner = harness(() => completed({ stdout: Buffer.from('controlled output\n') }));
  const escaped = UNIT.replace(/[^A-Za-z0-9]/g, (char) => `_${char.charCodeAt(0).toString(16)}`);
  assert.deepEqual(linuxFirstInstallConditionsArgv(UNIT), [
    '/usr/bin/busctl', '--system', '--no-pager', '--json=short', 'get-property', 'org.freedesktop.systemd1',
    `/org/freedesktop/systemd1/unit/${escaped}`, 'org.freedesktop.systemd1.Unit', 'Id', 'Conditions', 'Asserts',
    'ConditionTimestampMonotonic', 'AssertTimestampMonotonic', 'ConditionResult', 'AssertResult',
    'InvocationID', 'ActiveState', 'SubState',
  ]);
  assert.deepEqual(linuxFirstInstallShowArgv(UNIT), [SYSTEMCTL, 'show', UNIT,
    `${linuxServiceShowArgv(UNIT)[3]},Id,ConditionTimestampMonotonic,AssertTimestampMonotonic,ExecMainStartTimestampMonotonic,NRestarts`]);
  for (const command of [linuxFirstInstallShowArgv(UNIT), linuxFirstInstallConditionsArgv(UNIT),
    linuxServiceAbsenceArgv(UNIT), boundary(),
    availability(), evidence(), evidence(false)]) {
    assert.deepEqual(runner.invoke(command), { code: 0, stdout: 'controlled output\n', stderr: '', writes: 0 });
    const call = runner.calls.at(-1);
    assert.equal(call.executable, command[0]);
    assert.deepEqual(call.argv, command.slice(1));
    assert.equal(call.configuration.timeout, 5000);
  }
  assert.equal(runner.calls.length, 7);
});

test('fixed mutating commands each report a per-call execution, never cumulative or a postcondition proof', () => {
  const runner = harness();
  for (const command of [reload(), reload(), start()]) {
    const result = runner.invoke(command);
    assert.deepEqual(result, { code: 0, stdout: '', stderr: '', writes: 1 });
    assert.deepEqual(Reflect.ownKeys(result), ['code', 'stdout', 'stderr', 'writes']);
    assert.equal(Object.isFrozen(result), true);
  }
  assert.equal(runner.calls[0].configuration.timeout, 5000);
  assert.equal(runner.calls[2].configuration.timeout, 35_000);
  assert.equal(runner.calls.length, 3, 'no automatic retry or follow-up action');
});

test('every dispatch has closed immutable argv, stdin, cwd, environment, output bound and deadline', () => {
  const runner = harness((call) => {
    assert.equal(Object.isFrozen(call.argv), true);
    assert.equal(Object.isFrozen(call.configuration), true);
    assert.equal(Object.isFrozen(call.configuration.env), true);
    assert.equal(Object.getPrototypeOf(call.configuration.env), null);
    assert.equal(Object.isFrozen(call.configuration.stdio), true);
    assert.throws(() => { call.argv[0] = 'stop'; }, TypeError);
    assert.throws(() => { call.configuration.env.NODE_OPTIONS = '--import=private'; }, TypeError);
    return completed();
  });
  runner.invoke(reload());
  runner.invoke(linuxFirstInstallShowArgv(UNIT));
  runner.invoke(linuxFirstInstallConditionsArgv(UNIT));
  for (const { configuration } of runner.calls) {
    assert.deepEqual(configuration, {
      cwd: '/', env: { __proto__: null, LANG: 'C', LC_ALL: 'C', TZ: 'UTC', SYSTEMD_COLORS: '0', SYSTEMD_URLIFY: '0',
        SYSTEMD_PAGER: '', SYSTEMD_PAGERSECURE: '1' },
      stdio: ['ignore', 'pipe', 'pipe'], shell: false, timeout: 5000, killSignal: 'SIGKILL', maxBuffer: 64 * 1024,
    });
    for (const forbidden of ['PATH', 'HOME', 'NODE_OPTIONS', 'NODE_PATH', 'LD_PRELOAD', 'DBUS_SYSTEM_BUS_ADDRESS',
      'SYSTEMD_BUS_ADDRESS', 'SYSTEMD_HOST', 'SYSTEMD_UNIT_PATH']) assert.equal(Object.hasOwn(configuration.env, forbidden), false);
  }
});

test('the binding is copied, fixed to the admitted daemon target and cannot carry an executor or path', () => {
  let count = 0;
  const input = options();
  const invoke = createLinuxFirstInstallInvokeForTest(input, () => { count += 1; return completed(); });
  input.generation = 'd'.repeat(64);
  input.target.hostId = 'some-other-host';
  assert.equal(Object.isFrozen(invoke), true);
  assert.equal(invoke(start()).writes, 1);
  refusal(() => invoke([SYSTEMCTL, 'start', 'gjc-remote-bot.service']), { code: 'SERVICE_INVALID' });
  for (const invalid of [null, [], {}, { ...options(), generation: 'A'.repeat(64) },
    { ...options(), generation: GENERATION + '\n' }, { ...options(), generation: '' },
    { ...options(), target: { component: 'bot' } }, { ...options(), target: { ...TARGET, hostId: 'some-other-host' } },
    { ...options(), target: { ...TARGET, serviceKey: serviceKeyForTarget(TARGET) } },
    { ...options(), spawnSync() {} }, { ...options(), executable: SYSTEMCTL }, { ...options(), admitted: true }]) {
    refusal(() => createLinuxFirstInstallInvokeForTest(invalid, () => { count += 1; return completed(); }),
      { code: 'SERVICE_INVALID' });
    refusal(() => createLinuxFirstInstallInvoke(invalid), { code: 'SERVICE_INVALID' });
  }
  assert.equal(count, 1);
});

test('binding/argv proxies, accessors, holes, extras and subclasses refuse without evaluating user code', () => {
  let touched = 0;
  const getter = { get() { touched += 1; throw new Error('must not evaluate'); }, enumerable: true };
  const input = options();
  Object.defineProperty(input, 'generation', getter);
  const target = { ...TARGET };
  Object.defineProperty(target, 'hostId', getter);
  const trap = new Proxy({}, { ownKeys() { touched += 1; throw new Error('proxy'); } });
  for (const invalid of [input, { ...options(), target }, trap, { ...options(), target: trap }]) {
    refusal(() => createLinuxFirstInstallInvokeForTest(invalid, () => completed()), { code: 'SERVICE_INVALID' });
  }
  const runner = harness();
  const accessor = start(); Object.defineProperty(accessor, '1', getter);
  const hole = start(); delete hole[1];
  const extra = start(); extra.extra = 'not allowed';
  const symbol = start(); symbol[Symbol('extra')] = true;
  class Arguments extends Array {}
  const proxy = new Proxy(start(), { getOwnPropertyDescriptor() { touched += 1; throw new Error('proxy'); } });
  for (const invalid of [accessor, hole, extra, symbol, new Arguments(...start()), proxy, { ...start() }]) {
    refusal(() => runner.invoke(invalid), { code: 'SERVICE_INVALID' });
  }
  assert.equal(touched, 0);
  assert.equal(runner.calls.length, 0);
});

test('operational factory has no injected executor, extra argument or unsupported-caller bypass', () => {
  refusal(() => createLinuxFirstInstallInvoke(options(), () => completed()), { code: 'SERVICE_INVALID' });
  refusal(() => createLinuxFirstInstallInvokeForTest(options(), async () => completed()), { code: 'SERVICE_INVALID' });
  refusal(() => createLinuxFirstInstallInvokeForTest(options(), function* () { yield completed(); }), { code: 'SERVICE_INVALID' });
  refusal(() => createLinuxFirstInstallInvokeForTest(options(), () => completed(), {}), { code: 'SERVICE_INVALID' });
  const supportedCaller = process.platform === 'linux' && process.arch === 'x64' && process.getuid() === 0 &&
    process.geteuid() === 0 && process.getgid() === 0 && process.getegid() === 0;
  if (!supportedCaller) refusal(() => createLinuxFirstInstallInvoke(options()), { code: 'SERVICE_ACCESS_DENIED' });
  const runner = harness();
  refusal(() => runner.invoke(start(), { bypass: true }), { code: 'SERVICE_INVALID' });
  assert.equal(runner.calls.length, 0);
});

test('no shell, alternate executable/unit, general lifecycle action or widened query reaches spawn', () => {
  const runner = harness();
  const forbidden = [
    ['/bin/sh', '-c', 'systemctl start anything'], ['systemctl', 'start', UNIT], ['/bin/systemctl', 'start', UNIT],
    ['/usr/bin/env', SYSTEMCTL, 'start', UNIT], ['/usr/bin/sudo', SYSTEMCTL, 'start', UNIT],
    ...['stop', 'restart', 'reload', 'reload-or-restart', 'enable', 'disable', 'mask', 'unmask', 'kill', 'reset-failed',
      'daemon-reexec', 'uninstall'].map((action) => [SYSTEMCTL, action, UNIT]),
    [SYSTEMCTL, 'start', 'gjc-remote-bot.service'], [SYSTEMCTL, 'start', 'gjc-remote-daemon@.service'],
    [SYSTEMCTL, 'start', UNIT, 'other.service'], [SYSTEMCTL, '--user', 'start', UNIT],
    [SYSTEMCTL, 'daemon-reload', '--system'], [SYSTEMCTL, 'show', UNIT],
    [SYSTEMCTL, 'show', UNIT, '--property=MainPID'],
    [SYSTEMCTL, 'show', UNIT, '--property=MainPID,SubState,ActiveState,LoadState'],
    linuxServiceShowArgv(UNIT), [SYSTEMCTL, 'show', 'other.service', linuxFirstInstallShowArgv(UNIT)[3]],
    [...linuxFirstInstallShowArgv(UNIT), '--all'], [...boundary(), '--follow'],
    [JOURNALCTL, '--vacuum-time=1s'], [JOURNALCTL, '--file=/private'],
    [JOURNALCTL, '-u', 'other.service', '-b', '-n', '0', '--quiet', '--show-cursor'],
    [...availability(), '--follow'], [...evidence(), '--directory=/private'],
  ];
  for (const command of forbidden) refusal(() => runner.invoke(command), { code: 'SERVICE_INVALID' });
  assert.equal(runner.calls.length, 0);
});

test('only the exact 18-element conditions read may exceed the 12-element bound', () => {
  const runner = harness();
  const query = linuxFirstInstallConditionsArgv(UNIT);
  const forbidden = [
    ...query.map((_, index) => query.with(index, 'other')),
    ...query.map((_, index) => query.slice(0, index)),
    query.with(1, '--user'), query.with(4, 'set-property'), query.with(6, '/org/freedesktop/systemd1/unit/other_2eservice'),
    query.with(9, 'Asserts').with(10, 'Conditions'), [...query, 'Description'],
    [...evidence(), ...query.slice(-6)],
  ];
  for (const command of forbidden) refusal(() => runner.invoke(command), { code: 'SERVICE_INVALID' });
  assert.equal(runner.calls.length, 0);
});

test('journal selectors have canonical closed unit/boot/invocation/PID/cursor/time forms', () => {
  const runner = harness();
  const forbidden = [];
  for (const [index, values] of [
    [4, ['--output-fields=MESSAGE', '--output-fields=*']],
    [5, [`--boot=${BOOT.toUpperCase()}`, '--boot=0', '--boot=all']],
    [6, ['--unit=other.service']], [7, ['_SYSTEMD_UNIT=other.service']],
    [8, [`_SYSTEMD_INVOCATION_ID=${INVOCATION.toUpperCase()}`, '_SYSTEMD_INVOCATION_ID=']],
    [9, ['_PID=0', '_PID=04321', '_PID=-1', '_PID=2147483648', '_PID=1+2']],
    [10, ['--after-cursor=', '--after-cursor=cursor with space', '--after-cursor=cursor\n', '--after-cursor=\\escape',
      '--since=@-1', '--since=@01', '--since=@1.5', '--since=@9007199254740992', '--since=yesterday']],
    [11, ['--lines=+256', '--lines=+258', '--lines=257', '--lines=all']],
  ]) {
    for (const value of values) { const command = evidence(); command[index] = value; forbidden.push(command); }
  }
  for (const value of ['--cursor=', '--after-cursor=abc', '--cursor=a\0b', `--cursor=${'a'.repeat(LIMITS.argvElementBytes)}`]) {
    const command = availability(); command[7] = value; forbidden.push(command);
  }
  const extraMatch = evidence(); extraMatch.splice(10, 0, 'MESSAGE=anything'); forbidden.push(extraMatch);
  for (const command of forbidden) refusal(() => runner.invoke(command), { code: 'SERVICE_INVALID' });
  assert.equal(runner.calls.length, 0);
  for (const [pid, since] of [[1, 0], [2147483647, 9007199254740991]]) {
    const command = evidence(false); command[9] = `_PID=${pid}`; command[10] = `--since=@${since}`;
    assert.equal(runner.invoke(command).writes, 0);
  }
  const longest = availability();
  longest[7] = `--cursor=${'a'.repeat(LIMITS.argvElementBytes - '--cursor='.length)}`;
  assert.equal(runner.invoke(longest).writes, 0);
});

test('bounded valid UTF-8 output is preserved without BOM stripping or lossy replacement', () => {
  for (const [stdout, stderr] of [[Buffer.alloc(LIMITS.outputBytes, 97), Buffer.alloc(0)],
    [Buffer.alloc(0), Buffer.alloc(LIMITS.outputBytes, 98)],
    [Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('관찰\n')]), Buffer.from('warning\n')]]) {
    const runner = harness(() => completed({ stdout, stderr }));
    const result = runner.invoke(linuxFirstInstallShowArgv(UNIT));
    assert.equal(result.stdout, stdout.toString('utf8'));
    assert.equal(result.stderr, stderr.toString('utf8'));
    assert.equal(result.writes, 0);
  }
});

test('bad or overflowing output preserves confirmed mutating execution but never exposes partial bytes', () => {
  for (const patch of [
    { stdout: Buffer.alloc(LIMITS.outputBytes + 1) },
    { stdout: Buffer.alloc(LIMITS.outputBytes), stderr: Buffer.from('x') },
    { stderr: Buffer.from([0xff]) }, { stdout: Buffer.from([0xc3]) }, { stdout: 'not native Buffer output' },
    { stdout: null }, { stderr: new Uint8Array(1) },
  ]) {
    for (const [command, writes, ambiguous] of [[start(), 1, true], [linuxFirstInstallShowArgv(UNIT), 0, false],
      [linuxFirstInstallConditionsArgv(UNIT), 0, false]]) {
      const runner = harness(() => completed(patch));
      refusal(() => runner.invoke(command), { writes, ambiguous });
      assert.equal(runner.calls.length, 1);
    }
  }
  let touched = 0;
  const result = completed();
  Object.defineProperty(result, 'stdout', { get() { touched += 1; throw new Error('private'); } });
  refusal(() => harness(() => result).invoke(start()), { writes: 1, ambiguous: true });
  assert.equal(touched, 0);
});

test('cleanly reaped nonzero reads are data, while nonzero actions preserve their execution and uncertainty', () => {
  for (const code of [1, 127, 255]) {
    const runner = harness(() => completed({ status: code, stderr: Buffer.from('controlled diagnostic') }));
    assert.deepEqual(runner.invoke(linuxFirstInstallShowArgv(UNIT)),
      { code, stdout: '', stderr: 'controlled diagnostic', writes: 0 });
    for (const command of [start(), reload()]) refusal(() => runner.invoke(command), { writes: 1, ambiguous: true });
    assert.equal(runner.calls.length, 3);
  }
});

test('only fully consistent native pre-exec refusal proves a clean zero-write action', () => {
  for (const code of ['ENOENT', 'EACCES', 'ENOEXEC', 'EAGAIN', 'ENOMEM']) {
    const runner = harness(() => launchRefused(code));
    for (const command of [start(), reload(), linuxFirstInstallShowArgv(UNIT)]) {
      refusal(() => runner.invoke(command), { errno: constants.errno[code] });
    }
    assert.equal(runner.calls.length, 3);
  }
  for (const patch of [
    { pid: 1234 }, { status: 1 }, { signal: 'SIGKILL' }, { stdout: Buffer.alloc(0) },
    { error: { code: 'ENOENT', errno: -constants.errno.EACCES } },
    { error: { code: 'ENOENT' } }, { error: { errno: -constants.errno.ENOENT } },
  ]) {
    const result = launchRefused('ENOENT', patch);
    const value = result.error.errno;
    const errno = Number.isSafeInteger(value) ? Math.abs(value) : null;
    refusal(() => harness(() => result).invoke(start()), { ambiguous: true, errno });
  }
});

test('timeouts, signals, buffer-kills and unknown delivery never turn PID allocation into a confirmed effect', () => {
  for (const code of ['ETIMEDOUT', 'ENOBUFS', 'EINTR']) {
    const runner = harness(() => launchRefused(code, { pid: 1234, signal: 'SIGKILL',
      stdout: Buffer.from('private partial bytes'), stderr: Buffer.alloc(0) }));
    for (const [command, ambiguous] of [[start(), true], [reload(), true], [boundary(), false]]) {
      refusal(() => runner.invoke(command), { ambiguous, errno: constants.errno[code] });
    }
    assert.equal(runner.calls.length, 3, 'failure cannot trigger automatic retry, manager stop or cleanup');
  }
  for (const raw of [null, {}, Promise.resolve(completed()), completed({ status: null, signal: 'SIGTERM' }),
    completed({ pid: 0 }), completed({ status: -1 }), completed({ status: 256 }), completed({ error: null })]) {
    refusal(() => harness(() => raw).invoke(start()), { ambiguous: true });
    refusal(() => harness(() => raw).invoke(boundary()));
  }
});

test('the bot runner knows only the bot unit, and only it can stop a unit', () => {
  const BOT = 'gjc-remote-bot.service';
  const calls = [];
  const invoke = createLinuxBotInvokeForTest((executable, argv, configuration) => {
    calls.push({ argv: [executable, ...argv], configuration });
    return completed();
  });
  const forBot = (argv, lines) => argv.map((value) => value.replaceAll(UNIT, BOT).replace('--lines=+257', `--lines=+${lines}`));
  const trial = { bootId: 'linux:bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', unitName: BOT, invocationId: INVOCATION, mainPid: 4321, boundaryMs: 1_796_972_400_123 };
  const messages = linuxBotMessagesArgv(trial, CURSOR);
  for (const [argv, writes, timeout, maxBuffer] of [
    [linuxFirstInstallShowArgv(BOT), 0, 5000, 64 * 1024], [linuxFirstInstallConditionsArgv(BOT), 0, 5000, 64 * 1024],
    [linuxServiceAbsenceArgv(BOT), 0, 5000, 64 * 1024], [forBot(boundary()), 0, 5000, 64 * 1024],
    [forBot(availability()), 0, 5000, 1024 * 1024], [forBot(evidence(), 2049), 0, 5000, 1024 * 1024],
    [messages, 0, 5000, 1024 * 1024], [linuxBotMessagesArgv(trial, ''), 0, 5000, 1024 * 1024],
    [reload(), 1, 5000, 64 * 1024], [[SYSTEMCTL, 'start', BOT], 1, 35_000, 64 * 1024], [[SYSTEMCTL, 'stop', BOT], 1, 45_000, 64 * 1024],
    [[SYSTEMCTL, 'reset-failed', BOT], 1, 5000, 64 * 1024],
  ]) {
    assert.equal(invoke(argv).writes, writes, argv.join(' '));
    assert.deepEqual(calls.at(-1).argv, [...argv]);
    assert.deepEqual([calls.at(-1).configuration.timeout, calls.at(-1).configuration.maxBuffer], [timeout, maxBuffer], argv.join(' '));
  }
  const count = calls.length;
  for (const argv of [
    start(), [SYSTEMCTL, 'stop', UNIT], [SYSTEMCTL, 'reset-failed', UNIT], [SYSTEMCTL, 'reset-failed'], [SYSTEMCTL, 'restart', BOT], [SYSTEMCTL, 'kill', BOT], [SYSTEMCTL, 'stop', BOT, UNIT],
    linuxFirstInstallShowArgv(UNIT), evidence(), forBot(evidence(), 257), messages.with(11, '--lines=+33'), messages.with(6, `--unit=${UNIT}`),
    messages.with(4, '--output-fields=MESSAGE'), messages.with(9, '_PID=0'), [...messages.slice(0, 7), `--cursor=${CURSOR}`, '--lines=+1'],
  ]) refusal(() => invoke(argv), { code: 'SERVICE_INVALID' });
  assert.equal(calls.length, count);
  refusal(() => harness().invoke(messages), { code: 'SERVICE_INVALID' });
  const late = createLinuxBotInvokeForTest(() => launchRefused('ETIMEDOUT', { pid: 1234, signal: 'SIGKILL' }));
  refusal(() => late([SYSTEMCTL, 'stop', BOT]), { ambiguous: true, errno: constants.errno.ETIMEDOUT });
  refusal(() => createLinuxBotInvoke({}), { code: 'SERVICE_INVALID' });
  if (process.platform !== 'linux' || process.getuid() !== 0) refusal(() => createLinuxBotInvoke(), { code: 'SERVICE_ACCESS_DENIED' });
});

test('throwing spawn and hostile/malformed error evidence are sanitized without guessing execution or errno', () => {
  for (const error of [null, 'private raw error', Object.assign(new Error('private path'), { errno: -0x7fffffff }),
    { errno: 0 }, { errno: -constants.errno.EACCES }, { code: 'EACCES' }]) {
    const errno = error && typeof error === 'object' && error.errno === -constants.errno.EACCES ? constants.errno.EACCES : null;
    const runner = harness(() => { throw error; });
    refusal(() => runner.invoke(start()), { ambiguous: true, errno });
    refusal(() => runner.invoke(availability()), { errno });
    assert.equal(runner.calls.length, 2);
  }
  let touched = 0;
  const error = {};
  Object.defineProperty(error, 'errno', { get() { touched += 1; throw new Error('private'); } });
  Object.defineProperty(error, 'code', { get() { touched += 1; throw new Error('private'); } });
  refusal(() => harness(() => { throw error; }).invoke(start()), { ambiguous: true });
  const proxy = new Proxy({}, { ownKeys() { touched += 1; throw new Error('private'); } });
  refusal(() => harness(() => proxy).invoke(start()), { ambiguous: true });
  const result = completed();
  Object.defineProperty(result, 'status', { get() { touched += 1; throw new Error('private'); } });
  refusal(() => harness(() => result).invoke(start()), { ambiguous: true });
  assert.equal(touched, 0);
});
