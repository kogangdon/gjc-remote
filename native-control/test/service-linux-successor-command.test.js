import assert from 'node:assert/strict';
import { constants } from 'node:os';
import test from 'node:test';
import {
  LINUX_SUCCESSOR_COMMAND_LIMITS as LIMITS,
  LINUX_SUCCESSOR_SERVICE_KEY,
  LINUX_SUCCESSOR_UNIT,
  createLinuxSuccessorInvoke,
  createLinuxSuccessorInvokeForTest,
  linuxSuccessorCallerAdmitted,
  linuxSuccessorCommandArgv,
} from '../src/service-linux-successor-command.js';
import { linuxServiceShowArgv, linuxServiceUnitName } from '../src/service-linux.js';

// Deterministic unprivileged doubles ONLY: no child process, systemd, root or
// /usr/bin/systemctl is exercised. The guest cannot run those; the real
// spawn path is verified only by review of the literal executable binding.
const CODE = 'SERVICE_LINUX_SUCCESSOR_COMMAND_REFUSED';
const SYSTEMCTL = '/usr/bin/systemctl';
const KEY = 'gjc-first-install-daemon-16ea138cc41a90c78d3a0fbea270c0df7b512cbdfcb441879ec7cca455022134';
const UNIT = `gjc-remote-daemon@${KEY}.service`;
const ENVIRONMENT = {
  LANG: 'C', LC_ALL: 'C', TZ: 'UTC',
  SYSTEMD_COLORS: '0', SYSTEMD_URLIFY: '0', SYSTEMD_PAGER: '', SYSTEMD_PAGERSECURE: '1',
};
const show = () => [...linuxServiceShowArgv(UNIT)];
const accepted = {
  show: () => show(),
  reload: () => [SYSTEMCTL, 'daemon-reload'],
  start: () => [SYSTEMCTL, 'start', UNIT],
  stop: () => [SYSTEMCTL, 'stop', UNIT],
};

function completed(patch = {}) {
  return { pid: 1234, status: 0, signal: null, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), ...patch };
}

function harness(result = () => completed()) {
  const calls = [];
  const invoke = createLinuxSuccessorInvokeForTest({ unit: UNIT }, (program, argv, options) => {
    calls.push({ program, argv, options });
    return result(program, argv, options);
  });
  return { calls, invoke };
}

async function refused(promise, fields = {}) {
  await assert.rejects(promise, (error) => {
    assert.equal(error.code, CODE);
    assert.equal(typeof error.writes, 'number');
    assert.equal(typeof error.ambiguous, 'boolean');
    for (const [key, value] of Object.entries(fields)) assert.equal(error[key], value, key);
    return true;
  });
}

test('the fixed service key and unit name are the brief constants', () => {
  assert.equal(LINUX_SUCCESSOR_SERVICE_KEY, KEY);
  assert.equal(LINUX_SUCCESSOR_UNIT, UNIT);
  assert.equal(linuxServiceUnitName('daemon', KEY), UNIT);
});

for (const [name, build] of Object.entries(accepted)) {
  test(`${name} reaches the seam with the literal executable, exact argv and fixed environment`, async () => {
    const { calls, invoke } = harness(() => completed({ stdout: Buffer.from('ok\n') }));
    const result = await invoke(build());
    assert.equal(calls.length, 1);
    assert.equal(calls[0].program, SYSTEMCTL);
    assert.deepEqual(calls[0].argv, build().slice(1));
    const { options } = calls[0];
    assert.equal(options.shell, false);
    assert.equal(options.cwd, '/');
    assert.deepEqual({ ...options.env }, ENVIRONMENT);
    assert.deepEqual([...options.stdio], ['ignore', 'pipe', 'pipe']);
    assert.equal(options.killSignal, 'SIGKILL');
    assert.equal(options.maxBuffer, LIMITS.outputBytes);
    assert.deepEqual({ ...result }, { code: 0, stdout: 'ok\n', stderr: '', writes: name === 'show' ? 0 : 1 });
  });
}

test('accepted argv shapes are exactly those the stock helper produces', () => {
  const argvs = linuxSuccessorCommandArgv();
  assert.deepEqual(argvs.show, linuxServiceShowArgv(UNIT));
  assert.deepEqual(Object.keys(argvs).sort(), ['reload', 'show', 'start', 'stop']);
});

test('a show with a non-zero exit is returned unchanged with zero writes', async () => {
  const { invoke } = harness(() => completed({ status: 3, stderr: Buffer.from('Unit not found.\n') }));
  assert.deepEqual({ ...(await invoke(accepted.show())) }, { code: 3, stdout: '', stderr: 'Unit not found.\n', writes: 0 });
});

const OTHER = `gjc-remote-daemon@${'b'.repeat(64)}.service`;
const refusedArgv = {
  'kill verb': [SYSTEMCTL, 'kill', UNIT],
  'kill with signal': [SYSTEMCTL, 'kill', '--signal=SIGKILL', UNIT],
  restart: [SYSTEMCTL, 'restart', UNIT],
  'try-restart': [SYSTEMCTL, 'try-restart', UNIT],
  'reload-or-restart': [SYSTEMCTL, 'reload-or-restart', UNIT],
  reload: [SYSTEMCTL, 'reload', UNIT],
  enable: [SYSTEMCTL, 'enable', UNIT],
  disable: [SYSTEMCTL, 'disable', UNIT],
  mask: [SYSTEMCTL, 'mask', UNIT],
  unmask: [SYSTEMCTL, 'unmask', UNIT],
  'reset-failed': [SYSTEMCTL, 'reset-failed', UNIT],
  isolate: [SYSTEMCTL, 'isolate', UNIT],
  edit: [SYSTEMCTL, 'edit', UNIT],
  'set-property': [SYSTEMCTL, 'set-property', UNIT, 'CPUQuota=1%'],
  'stop another unit': [SYSTEMCTL, 'stop', OTHER],
  'start another unit': [SYSTEMCTL, 'start', OTHER],
  'stop the template': [SYSTEMCTL, 'stop', 'gjc-remote-daemon@.service'],
  'stop the bot': [SYSTEMCTL, 'stop', 'gjc-remote-bot.service'],
  'show another unit': [...linuxServiceShowArgv(OTHER)],
  'show with fewer properties': show().slice(0, 3).concat('--property=Id'),
  'show with an extra argument': [...show(), '--all'],
  'show with a changed property list': show().map((value, index) => (index === 3 ? `${value},Description` : value)),
  'stop without unit': [SYSTEMCTL, 'stop'],
  'start without unit': [SYSTEMCTL, 'start'],
  'stop with force option': [SYSTEMCTL, 'stop', '--force', UNIT],
  'stop with option after unit': [SYSTEMCTL, 'stop', UNIT, '--no-block'],
  'stop with option before verb': [SYSTEMCTL, '--no-block', 'stop', UNIT],
  'stop with trailing extra unit': [SYSTEMCTL, 'stop', UNIT, UNIT],
  'reordered stop': ['stop', SYSTEMCTL, UNIT],
  'reload with extra argument': [SYSTEMCTL, 'daemon-reload', '--no-block'],
  'daemon-reexec': [SYSTEMCTL, 'daemon-reexec'],
  'other executable': ['/bin/systemctl', 'stop', UNIT],
  'relative executable': ['systemctl', 'stop', UNIT],
  'journalctl': ['/usr/bin/journalctl', '-u', UNIT],
  'shell string': ['/bin/sh', '-c', `systemctl stop ${UNIT}`],
  'empty element': [SYSTEMCTL, 'stop', ''],
  'empty verb': [SYSTEMCTL, '', UNIT],
  'unit with trailing space': [SYSTEMCTL, 'stop', `${UNIT} `],
  'unit with newline': [SYSTEMCTL, 'stop', `${UNIT}\n`],
  'empty argv': [],
  'executable only': [SYSTEMCTL],
  'non-string element': [SYSTEMCTL, 'stop', 5],
  'null element': [SYSTEMCTL, 'stop', null],
  'object element': [SYSTEMCTL, 'stop', { toString: () => UNIT }],
  'string instead of array': `${SYSTEMCTL} stop ${UNIT}`,
  null: null,
  undefined,
};
for (const [name, argv] of Object.entries(refusedArgv)) {
  test(`refuses before any spawn: ${name}`, async () => {
    const { calls, invoke } = harness();
    await refused(invoke(argv), { writes: 0, ambiguous: false });
    assert.equal(calls.length, 0);
  });
}

test('refuses a sparse array, an array with extra properties, a subclass and a proxy before any spawn', async () => {
  const { calls, invoke } = harness();
  const sparse = [SYSTEMCTL, 'stop', UNIT];
  delete sparse[2];
  const extra = Object.assign([SYSTEMCTL, 'stop', UNIT], { extra: 'x' });
  class Sub extends Array {}
  const sub = Sub.from([SYSTEMCTL, 'stop', UNIT]);
  const proxy = new Proxy(accepted.stop(), {});
  const getter = [SYSTEMCTL, 'stop'];
  Object.defineProperty(getter, 2, { enumerable: true, get: () => UNIT });
  for (const argv of [sparse, extra, sub, proxy, getter]) {
    await refused(invoke(argv), { writes: 0, ambiguous: false });
  }
  assert.equal(calls.length, 0);
});

test('refuses extra invoke arguments before any spawn', async () => {
  const { calls, invoke } = harness();
  await refused(invoke(accepted.stop(), {}), { writes: 0 });
  await refused(invoke(), { writes: 0 });
  assert.equal(calls.length, 0);
});

test('the argv is validated as a snapshot: later mutation of the caller array changes nothing', async () => {
  const { calls, invoke } = harness();
  const argv = accepted.stop();
  await invoke(argv);
  argv[1] = 'kill';
  assert.deepEqual(calls[0].argv, ['stop', UNIT]);
});

test('binding: only the fixed unit is accepted and no extra field', () => {
  const seam = () => completed();
  for (const options of [
    { unit: OTHER }, { unit: 'gjc-remote-daemon@.service' }, { unit: '' }, { unit: null }, {},
    { unit: UNIT, extra: 1 }, null, 'unit', [UNIT],
  ]) {
    assert.throws(() => createLinuxSuccessorInvokeForTest(options, seam), (error) => error.code === CODE);
  }
  assert.throws(() => createLinuxSuccessorInvokeForTest({ unit: UNIT }), (error) => error.code === CODE);
  assert.throws(() => createLinuxSuccessorInvokeForTest({ unit: UNIT }, 'spawn'), (error) => error.code === CODE);
  assert.throws(() => createLinuxSuccessorInvokeForTest({ unit: UNIT }, async () => completed()), (error) => error.code === CODE);
  assert.throws(() => createLinuxSuccessorInvokeForTest({ unit: UNIT }, seam, seam), (error) => error.code === CODE);
});

test('the production factory refuses a binding or a caller that is not the isolated root controller', () => {
  assert.throws(() => createLinuxSuccessorInvoke({ unit: OTHER }), (error) => error.code === CODE && error.reason === 'binding');
  assert.throws(() => createLinuxSuccessorInvoke(), (error) => error.code === CODE);
  if (process.platform !== 'linux' || process.arch !== 'x64' || process.getuid() !== 0) {
    assert.throws(() => createLinuxSuccessorInvoke({ unit: UNIT }), (error) => error.code === CODE && error.reason === 'caller');
  }
});

test('run-time bounds are per verb, stop exceeds the 35 s TimeoutStopSec, and they are passed to the spawn', async () => {
  assert.deepEqual({ ...LIMITS }, {
    outputBytes: 65536, showDeadlineMs: 5000, reloadDeadlineMs: 5000, startDeadlineMs: 35000, stopDeadlineMs: 45000,
  });
  assert.ok(Object.isFrozen(LIMITS));
  assert.ok(LIMITS.stopDeadlineMs > 35_000);
  const { calls, invoke } = harness();
  for (const build of Object.values(accepted)) await invoke(build());
  assert.deepEqual(calls.map((call) => call.options.timeout), [
    LIMITS.showDeadlineMs, LIMITS.reloadDeadlineMs, LIMITS.startDeadlineMs, LIMITS.stopDeadlineMs,
  ]);
});

for (const name of ['show', 'reload', 'start', 'stop']) {
  const mutating = name !== 'show';
  test(`${name}: output exactly at the bound passes, one byte more fails and is not retried`, async () => {
    const half = LIMITS.outputBytes / 2;
    const inside = harness(() => completed({ stdout: Buffer.alloc(half, 0x61), stderr: Buffer.alloc(half, 0x62) }));
    const result = await inside.invoke(accepted[name]());
    assert.equal(result.stdout.length + result.stderr.length, LIMITS.outputBytes);

    const outside = harness(() => completed({ stdout: Buffer.alloc(half + 1, 0x61), stderr: Buffer.alloc(half, 0x62) }));
    await refused(outside.invoke(accepted[name]()), {
      reason: 'output', writes: mutating ? 1 : 0, ambiguous: mutating,
    });
    assert.equal(outside.calls.length, 1);
  });

  test(`${name}: a deadline hit fails, is not retried and cannot be mistaken for success`, async () => {
    const { calls, invoke } = harness(() => ({
      pid: 77, status: null, signal: 'SIGKILL', stdout: Buffer.alloc(0), stderr: Buffer.alloc(0),
      error: Object.assign(new Error('spawnSync systemctl ETIMEDOUT'), { code: 'ETIMEDOUT', errno: -constants.errno.ETIMEDOUT }),
    }));
    await refused(invoke(accepted[name]()), { reason: 'deadline', writes: mutating ? 1 : 0, ambiguous: mutating });
    assert.equal(calls.length, 1);
  });

  test(`${name}: the spawn buffer overflow (ENOBUFS) fails as output and is not retried`, async () => {
    const { calls, invoke } = harness(() => ({
      pid: 77, status: null, signal: 'SIGKILL', stdout: Buffer.alloc(0), stderr: Buffer.alloc(0),
      error: Object.assign(new Error('spawnSync ENOBUFS'), { code: 'ENOBUFS', errno: -constants.errno.ENOBUFS }),
    }));
    await refused(invoke(accepted[name]()), { reason: 'output', writes: mutating ? 1 : 0, ambiguous: mutating });
    assert.equal(calls.length, 1);
  });
}

test('a launch that never executed has zero writes and is not ambiguous; an unknown launch failure is', async () => {
  const notRun = harness(() => ({
    pid: 0, status: null, signal: null, stdout: null, stderr: null,
    error: Object.assign(new Error('private path'), { code: 'ENOENT', errno: -constants.errno.ENOENT }),
  }));
  await refused(notRun.invoke(accepted.stop()), { reason: 'execution', writes: 0, ambiguous: false });
  assert.equal(notRun.calls.length, 1);

  const unknown = harness(() => ({
    pid: 0, status: null, signal: null, stdout: null, stderr: null,
    error: Object.assign(new Error('x'), { code: 'EIO', errno: -constants.errno.EIO }),
  }));
  await refused(unknown.invoke(accepted.stop()), { reason: 'execution', writes: 0, ambiguous: true });
});

test('a throwing seam fails closed as ambiguous for a mutating command and is not retried', async () => {
  const { calls, invoke } = harness(() => { throw new Error('/private/path leaked'); });
  await refused(invoke(accepted.stop()), { reason: 'spawn', writes: 0, ambiguous: true });
  assert.equal(calls.length, 1);
  const read = harness(() => { throw new Error('boom'); });
  await refused(read.invoke(accepted.show()), { reason: 'spawn', writes: 0, ambiguous: false });
});

test('a mutating command with a non-zero exit fails with one counted write and is not retried', async () => {
  for (const name of ['reload', 'start', 'stop']) {
    const { calls, invoke } = harness(() => completed({ status: 1, stderr: Buffer.from('Failed\n') }));
    await refused(invoke(accepted[name]()), { reason: 'exit', writes: 1, ambiguous: true });
    assert.equal(calls.length, 1);
  }
});

test('a signal-terminated child, a missing pid, an out-of-range status and non-buffer output all fail', async () => {
  const bad = [
    { signal: 'SIGKILL', status: null },
    { pid: 0 },
    { pid: undefined },
    { status: 256 },
    { status: -1 },
    { status: 0.5 },
    { status: null },
    { stdout: 'text' },
    { stderr: null },
    { stdout: Buffer.from([0xff, 0xfe]) },
  ];
  for (const patch of bad) {
    const { invoke } = harness(() => completed(patch));
    await refused(invoke(accepted.stop()), { ambiguous: true });
  }
  for (const raw of [null, 'x', [], undefined]) {
    const { invoke } = harness(() => raw);
    await refused(invoke(accepted.stop()), { ambiguous: true });
  }
});

test('errors never carry output, exception text or paths', async () => {
  const { invoke } = harness(() => completed({ status: 1, stdout: Buffer.from('SECRET-OUT'), stderr: Buffer.from('SECRET-ERR') }));
  await assert.rejects(invoke(accepted.stop()), (error) => {
    assert.ok(!JSON.stringify({ ...error, message: error.message }).includes('SECRET'));
    return true;
  });
});

test('caller admission is root on Linux x64 with every id zero and nothing else', () => {
  const root = { platform: 'linux', arch: 'x64', uid: 0, euid: 0, gid: 0, egid: 0 };
  assert.equal(linuxSuccessorCallerAdmitted(root), true);
  for (const patch of [
    { platform: 'win32' }, { platform: 'darwin' }, { arch: 'arm64' }, { uid: 1000 }, { euid: 1000 }, { gid: 1000 }, { egid: 1000 },
  ]) assert.equal(linuxSuccessorCallerAdmitted({ ...root, ...patch }), false, JSON.stringify(patch));
});

test('a result object with a getter, a proxy or a foreign prototype is not trusted', async () => {
  const withGetter = completed();
  Object.defineProperty(withGetter, 'status', { enumerable: true, get: () => 0 });
  const withErrorGetter = completed();
  Object.defineProperty(withErrorGetter, 'error', { enumerable: true, get: () => undefined });
  const withStdoutGetter = completed();
  Object.defineProperty(withStdoutGetter, 'stdout', { enumerable: true, get: () => Buffer.alloc(0) });
  const missingPid = completed();
  delete missingPid.pid;
  for (const raw of [withGetter, withErrorGetter, withStdoutGetter, missingPid, new Proxy(completed(), {}), Object.create({ pid: 1, status: 0, signal: null })]) {
    const { calls, invoke } = harness(() => raw);
    await refused(invoke(accepted.stop()), { ambiguous: true });
    assert.equal(calls.length, 1);
  }
});

test('stdout and stderr are checked as separate buffers and a pid outside the id range is not a run', async () => {
  for (const patch of [{ stdout: new Proxy(Buffer.alloc(0), {}) }, { stderr: new Proxy(Buffer.alloc(0), {}) }, { stderr: 'text' }]) {
    const { invoke } = harness(() => completed(patch));
    await refused(invoke(accepted.stop()), { reason: 'output', writes: 1, ambiguous: true });
  }
  for (const pid of [0x80000000, -5, '12', 0]) {
    const { invoke } = harness(() => completed({ pid }));
    await refused(invoke(accepted.stop()), { reason: 'execution', writes: 0, ambiguous: true });
  }
});

test('a status above 255, a negative status and a signal each fail a read as well', async () => {
  for (const patch of [{ status: 256 }, { status: -1 }, { signal: 'SIGTERM', status: null }, { signal: 'SIGKILL' }]) {
    const { invoke } = harness(() => completed(patch));
    await refused(invoke(accepted.show()), { reason: 'execution', writes: 0 });
  }
});

test('a launch error is not "never executed" unless every field says so', async () => {
  const base = { pid: 0, status: null, signal: null, stdout: null, stderr: null,
    error: Object.assign(new Error('x'), { code: 'ENOENT', errno: -constants.errno.ENOENT }) };
  for (const patch of [{ pid: 55 }, { status: 0 }, { signal: 'SIGKILL' }, { stdout: Buffer.alloc(0) }, { stderr: Buffer.alloc(0) }]) {
    const { invoke } = harness(() => ({ ...base, ...patch }));
    await refused(invoke(accepted.stop()), { reason: 'execution', ambiguous: true });
  }
  const { invoke } = harness(() => base);
  await refused(invoke(accepted.stop()), { reason: 'execution', writes: 0, ambiguous: false });
});

test('binding refuses a prototype-carrying options object, a proxy and a getter', () => {
  const seam = () => completed();
  class Options { constructor() { this.unit = UNIT; } }
  assert.throws(() => createLinuxSuccessorInvokeForTest(new Options(), seam), (error) => error.code === CODE);
  assert.throws(() => createLinuxSuccessorInvokeForTest(new Proxy({ unit: UNIT }, {}), seam), (error) => error.code === CODE);
  assert.throws(() => createLinuxSuccessorInvokeForTest(Object.create({ unit: UNIT }), seam), (error) => error.code === CODE);
  const getter = {};
  Object.defineProperty(getter, 'unit', { enumerable: true, get: () => UNIT });
  assert.throws(() => createLinuxSuccessorInvokeForTest(getter, seam), (error) => error.code === CODE);
});

test('a proxy or generator as test executor is refused', () => {
  assert.throws(() => createLinuxSuccessorInvokeForTest({ unit: UNIT }, new Proxy(() => completed(), {})), (error) => error.code === CODE);
  function* generator() { yield completed(); }
  assert.throws(() => createLinuxSuccessorInvokeForTest({ unit: UNIT }, generator), (error) => error.code === CODE);
});

test('the production factory refuses extra arguments and a proxy or extra-field binding', () => {
  assert.throws(() => createLinuxSuccessorInvoke({ unit: UNIT }, 1), (error) => error.code === CODE && error.reason === 'binding');
  assert.throws(() => createLinuxSuccessorInvoke(new Proxy({ unit: UNIT }, {})), (error) => error.reason === 'binding');
  assert.throws(() => createLinuxSuccessorInvoke({ unit: UNIT, extra: 1 }), (error) => error.reason === 'binding');
});

test('every accepted call spawns exactly the four verbs and nothing else across repeated use', async () => {
  const { calls, invoke } = harness();
  for (let round = 0; round < 3; round += 1) for (const build of Object.values(accepted)) await invoke(build());
  const verbs = new Set(calls.map((call) => call.argv[0]));
  assert.deepEqual([...verbs].sort(), ['daemon-reload', 'show', 'start', 'stop']);
  assert.ok(calls.every((call) => call.program === SYSTEMCTL));
});
