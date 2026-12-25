import assert from 'node:assert/strict';
import test from 'node:test';
import { registerHooks } from 'node:module';

const RUNNER_KEY = 'gjc.linux-successor-journal-range.test-runner';
const subjectUrl = new URL('../linux-successor-journal-range.mjs?controlled-range-test', import.meta.url);
const hook = registerHooks({
  resolve(specifier, context, next) {
    if (context.parentURL === subjectUrl.href && specifier === 'node:child_process') {
      const source = `export function spawnSync(...args) { return globalThis[Symbol.for(${JSON.stringify(RUNNER_KEY)})](...args); }`;
      return { shortCircuit: true, url: `data:text/javascript,${encodeURIComponent(source)}` };
    }
    return next(specifier, context);
  },
});
let range;
try { range = await import(subjectUrl.href); }
finally { hook.deregister(); }

const {
  LINUX_SUCCESSOR_JOURNAL_RANGE_DAEMON_UNIT: DAEMON_UNIT,
  LINUX_SUCCESSOR_JOURNAL_RANGE_LIMITS: LIMITS,
  collectLinuxSuccessorJournalRange,
  projectLinuxSuccessorJournalRange,
} = range;
const CODE = 'LINUX_SUCCESSOR_JOURNAL_RANGE_REFUSED';
const BOOT = 'a1b2c3d4-0102-0304-0506-0708090a0b0c';
const BOOT32 = BOOT.replaceAll('-', '');
const DOMAIN = '0123456789abcdef0123456789abcdef';
const fromCursor = cursor(10n);
const CONTROLLER = 'gjc-successor-controller-retired-1.service';
const NOT_AFTER = '123456789000';

function cursor(sequence, { domain = DOMAIN, boot = BOOT32 } = {}) {
  return `s=${domain};i=${sequence.toString(16)};b=${boot};m=1;t=2;x=3`;
}

function journalRow(sequence, overrides = {}) {
  return {
    MESSAGE: 'Started GJC successor service.',
    PRIORITY: '6',
    UNIT: DAEMON_UNIT,
    _BOOT_ID: BOOT32,
    _PID: '1',
    __CURSOR: cursor(BigInt(sequence)),
    __MONOTONIC_TIMESTAMP: '123456789',
    __SEQNUM: String(sequence),
    __SEQNUM_ID: DOMAIN,
    ...overrides,
  };
}

function project(records, controllerUnits = []) {
  return projectLinuxSuccessorJournalRange({ fromCursor, bootId: BOOT, controllerUnits, records });
}

const fileTrace = [
  "Considering root directory '/run/log/journal'.",
  'Root directory /run/log/journal added.',
  `Directory /run/log/journal/${DOMAIN} added.`,
  'Journal effective settings seal=no keyed_hash=yes compress=ZSTD compress_threshold_bytes=8B',
  `File /run/log/journal/${DOMAIN}/system.journal added.`,
  `Journal filter: _BOOT_ID=${BOOT32}`,
  `Directory /run/log/journal/${DOMAIN} removed.`,
  'Root directory /run/log/journal removed.',
  'mmap cache statistics: 1 category cache hit, 2 window list hit, 3 miss',
  '',
].join('\n');
function commandResult(stdout, overrides = {}) {
  return { status: 0, signal: null, stdout, stderr: Buffer.from(fileTrace), ...overrides };
}

function setRunner(fn) {
  globalThis[Symbol.for(RUNNER_KEY)] = fn;
}

test('pure projection counts every unfiltered row but selects only PID 1 target-unit fields', () => {
  const projected = project([
    journalRow(11, { SECRET: 'never copied', INVOCATION_ID: '1'.repeat(32), JOB_TYPE: 'start' }),
    journalRow(12, { _PID: '4242' }),
    journalRow(13, {
      UNIT: 'unrelated.service', _PID: '1', MESSAGE_ID: 'e9bf28e6e834481bb6f48f548ad13606',
      MESSAGE: 'Journal missed 2 messages',
    }),
    journalRow(14, { UNIT: CONTROLLER, MESSAGE: 'Controller stopped.' }),
    journalRow(15, { UNIT: 'gjc-successor-controller-other.service', MESSAGE: 'not an allowed controller' }),
  ], [CONTROLLER]);

  assert.equal(projected.fromCursor, fromCursor);
  assert.equal(projected.toCursor, cursor(15n));
  assert.deepEqual(projected.range, {
    seqnumId: DOMAIN, firstSeqnum: '11', lastSeqnum: '15', count: 5, lossNotices: 1,
  });
  assert.deepEqual(projected.records.map(row => row.UNIT), [DAEMON_UNIT, CONTROLLER]);
  assert.deepEqual(Object.keys(projected.records[0]).sort(), [
    'INVOCATION_ID', 'JOB_TYPE', 'MESSAGE', 'PRIORITY', 'UNIT', '_BOOT_ID', '_PID', '__CURSOR',
    '__MONOTONIC_TIMESTAMP', '__SEQNUM', '__SEQNUM_ID',
  ].sort());
  assert.equal(Object.hasOwn(projected.records[0], 'SECRET'), false);
});

test('empty unfiltered ranges preserve the explicit cursor and encode zero records', () => {
  const empty = project([]);
  assert.equal(empty.fromCursor, fromCursor);
  assert.equal(empty.toCursor, fromCursor);
  assert.deepEqual(empty.range, {
    seqnumId: DOMAIN, firstSeqnum: '11', lastSeqnum: '10', count: 0, lossNotices: 0,
  });
  assert.deepEqual(empty.records, []);
});

test('both loss and suppression notices are detected even when their units are not projected', () => {
  const projected = project([
    journalRow(11, { UNIT: 'systemd-journald.service', MESSAGE_ID: 'a596d6fe7bfa4994828e72309e95d61e' }),
    journalRow(12, { UNIT: 'other.service', MESSAGE_ID: ['e9bf28e6e834481bb6f48f548ad13606', 'a'.repeat(32)] }),
    journalRow(13, { UNIT: 'other.service', MESSAGE: 'Forwarding to syslog missed 2 messages.' }),
    journalRow(14, { UNIT: 'other.service', MESSAGE: Array(100).fill(255) }),
  ]);
  assert.equal(projected.range.lossNotices, 2);
  assert.deepEqual(projected.records, []);
});

test('projection refuses missing sequence fields, domain changes, gaps, wrong boots, and malformed cursors', () => {
  const missingSeq = journalRow(11);
  delete missingSeq.__SEQNUM;
  assert.throws(() => project([missingSeq]), { code: CODE });

  const missingDomain = journalRow(11);
  delete missingDomain.__SEQNUM_ID;
  assert.throws(() => project([missingDomain]), { code: CODE });

  assert.throws(() => project([journalRow(11, {
    __SEQNUM_ID: 'f'.repeat(32), __CURSOR: cursor(11n, { domain: 'f'.repeat(32) }),
  })]), { code: CODE });
  assert.throws(() => project([journalRow(12)]), { code: CODE });
  assert.throws(() => project([journalRow(11, { UNIT: [DAEMON_UNIT, 'other.service'] })]), { code: CODE });
  assert.throws(() => project([journalRow(11, { _BOOT_ID: 'b'.repeat(32) })]), { code: CODE });
  assert.throws(() => project([journalRow(11, { __CURSOR: 'not-a-cursor' })]), { code: CODE });
  assert.throws(() => projectLinuxSuccessorJournalRange({
    fromCursor: cursor(10n, { boot: 'b'.repeat(32) }), bootId: BOOT, controllerUnits: [], records: [],
  }), { code: CODE });
});

test('projection rejects proxies and accessors without evaluating caller properties', () => {
  let called = false;
  const accessor = journalRow(11);
  Object.defineProperty(accessor, '__SEQNUM', {
    enumerable: true,
    get() { called = true; throw new Error('getter executed'); },
  });
  assert.throws(() => project([accessor]), { code: CODE });
  assert.equal(called, false);
  assert.throws(() => project(new Proxy([], {})), { code: CODE });
  assert.throws(() => project([new Proxy(journalRow(11), {})]), { code: CODE });
});

test('controller unit selection is explicitly bounded and rejects unrelated names', () => {
  const unrelated = journalRow(11, { UNIT: 'gjc-remote-daemon@other.service' });
  assert.deepEqual(project([unrelated]).records, []);
  assert.throws(() => project([unrelated], ['attacker.service']), { code: CODE });
  assert.throws(() => project([unrelated], [CONTROLLER, CONTROLLER]), { code: CODE });
  assert.throws(() => project([unrelated], Array(LIMITS.controllerUnits + 1).fill(CONTROLLER)), { code: CODE });
});

test('collector invokes only fixed journalctl with explicit boot and previous cursor, without unit filters', () => {
  const stdout = Buffer.from(`${JSON.stringify(journalRow(11))}\n`, 'utf8');
  const calls = [];
  setRunner((...args) => {
    calls.push(args);
    return commandResult(calls.length === 1 ? stdout : Buffer.concat([Buffer.from(`${JSON.stringify(journalRow(10))}\n`), stdout]));
  });

  const result = collectLinuxSuccessorJournalRange({ fromCursor, bootId: BOOT, controllerUnits: [], notAfterNs: NOT_AFTER });
  assert.equal(calls.length, 2);
  assert.equal(calls[0][1].at(-1), '--lines=1');
  const [program, args, options] = calls[1];
  assert.equal(program, '/usr/bin/journalctl');
  assert.deepEqual(args, [
    '--quiet', '--no-pager', '--output=json', '--all', `--boot=${BOOT32}`, `--cursor=${fromCursor}`,
  ]);
  assert.equal(args.some(argument => argument.startsWith('--unit=') || argument.startsWith('UNIT=')), false);
  assert.equal(options.cwd, '/');
  assert.equal(options.shell, false);
  assert.equal(options.env.SYSTEMD_LOG_LEVEL, 'debug');
  assert.ok(options.timeout > 0 && options.timeout <= LIMITS.deadlineMs);
  assert.equal(options.maxBuffer, LIMITS.outputBytes);
  assert.deepEqual(result.range, { seqnumId: DOMAIN, firstSeqnum: '11', lastSeqnum: '11', count: 1, lossNotices: 0 });
});

test('inclusive cursor and separately pinned end must both be present, even on rotation', () => {
  const collect = () => collectLinuxSuccessorJournalRange({ fromCursor, bootId: BOOT, controllerUnits: [], notAfterNs: NOT_AFTER });
  const rows = (...seq) => commandResult(Buffer.from(seq.map(n => `${JSON.stringify(journalRow(n))}\n`).join('')));
  for (const batch of [rows(), rows(11), rows(10), rows(10, 12)]) {
    setRunner((_, args) => args.at(-1) === '--lines=1' ? rows(11) : batch);
    assert.throws(collect, { code: CODE });
  }
  setRunner((_, args) => args.at(-1) === '--lines=1' ? rows(10) : rows(10, 11));
  assert.equal(collect().toCursor, fromCursor);
});

test('rows logged after the sample are left for the next excerpt without a gap', () => {
  const at = { 10: '1', 11: '123456789', 12: '123456790', 13: '123456788' };
  const rows = (...seq) => commandResult(Buffer.from(seq.map(n =>
    `${JSON.stringify(journalRow(n, { __MONOTONIC_TIMESTAMP: at[n] }))}\n`).join('')));
  const collect = (from, notAfterNs) => {
    setRunner((_, args) => args.at(-1) === '--lines=1' ? rows(13)
      : rows(...[10, 11, 12, 13].filter(n => n >= Number(from))));
    return collectLinuxSuccessorJournalRange({ fromCursor: cursor(from), bootId: BOOT, controllerUnits: [], notAfterNs });
  };
  // Row 13 is older than row 12 but follows it in the journal, so it waits too.
  const first = collect(10n, NOT_AFTER);
  assert.equal(first.toCursor, cursor(11n));
  assert.equal(first.range.count, 1);
  const second = collect(11n, '123456790000');
  assert.equal(second.fromCursor, first.toCursor);
  assert.deepEqual(second.records.map(row => row.__SEQNUM), ['12', '13']);
  // The journal truncates to microseconds: up to 999 ns later is still included.
  assert.equal(collect(10n, '123456788001').toCursor, cursor(11n));
  const none = collect(10n, '123456788000');
  assert.equal(none.toCursor, cursor(10n));
  assert.equal(none.range.count, 0);
  assert.throws(() => collect(10n, '-1'), { code: CODE });
});

test('a skipped journal file or disabled debug output invalidates either read even with a valid tail', () => {
  for (const diagnostic of ['', `${fileTrace}Can't iterate through /run/log/journal/abc/system.journal, ignoring: I/O error\n`,
    `${fileTrace}Encountered invalid entry while bisecting, cutting algorithm short.\n`,
    `${fileTrace}unrecognized diagnostic\n`,
    `${fileTrace}Failed to open journal file /run/log/journal/abc/user.journal: Permission denied\n`]) {
    for (const badCall of [1, 2]) {
      let count = 0;
      setRunner(() => commandResult(Buffer.from(`${JSON.stringify(journalRow(10))}\n`),
        ++count === badCall ? { stderr: Buffer.from(diagnostic) } : {}));
      assert.throws(() => collectLinuxSuccessorJournalRange({ fromCursor, bootId: BOOT, controllerUnits: [], notAfterNs: NOT_AFTER }), { code: CODE });
      assert.equal(count, badCall);
    }
  }
});

test('collector rejects timeout, nonzero exit, stderr, oversized output, and malformed JSON output', () => {
  const failures = [
    commandResult(Buffer.alloc(0), { status: null, signal: 'SIGKILL', error: Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' }) }),
    commandResult(Buffer.alloc(0), { status: 1 }),
    commandResult(Buffer.alloc(0), { stderr: Buffer.from('warning') }),
    commandResult(Buffer.alloc(LIMITS.outputBytes + 1)),
    commandResult(Buffer.from('{"truncated":true}', 'utf8')),
    commandResult(Buffer.from([0xff, 0x0a])),
  ];
  for (const failed of failures) {
    setRunner(() => failed);
    assert.throws(() => collectLinuxSuccessorJournalRange({ fromCursor, bootId: BOOT, controllerUnits: [], notAfterNs: NOT_AFTER }), { code: CODE });
  }
});

test('collector refuses excessive row counts and invalid requests before invoking journalctl', () => {
  const calls = [];
  setRunner((...args) => { calls.push(args); return commandResult(Buffer.alloc(0)); });
  assert.throws(() => project(Array(LIMITS.records + 1).fill(journalRow(11))), { code: CODE });
  assert.throws(() => collectLinuxSuccessorJournalRange({ fromCursor: 'invalid', bootId: BOOT, controllerUnits: [], notAfterNs: NOT_AFTER }), { code: CODE });
  assert.equal(calls.length, 0);
});

test.after(() => { delete globalThis[Symbol.for(RUNNER_KEY)]; });
