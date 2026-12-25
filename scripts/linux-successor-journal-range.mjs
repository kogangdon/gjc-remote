import { spawnSync } from 'node:child_process';
import { types } from 'node:util';
import { assertStrictText, parseStrictJson } from '../shared/strict-json.js';
import { serviceKeyForTarget } from '../shared/service-lifecycle-envelope.js';

export const LINUX_SUCCESSOR_JOURNAL_RANGE_LIMITS = Object.freeze({
  outputBytes: 16 << 20,
  records: 200000,
  controllerUnits: 16,
  deadlineMs: 5000,
});

const CODE = 'LINUX_SUCCESSOR_JOURNAL_RANGE_REFUSED';
const JOURNALCTL = '/usr/bin/journalctl';
const DAEMON_HOST_ID = 'gjc-first-install-daemon';
export const LINUX_SUCCESSOR_JOURNAL_RANGE_DAEMON_UNIT =
  `gjc-remote-daemon@${serviceKeyForTarget({ component: 'daemon', hostId: DAEMON_HOST_ID })}.service`;
const BOOT = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const CURSOR = /^s=([0-9a-f]{32});i=([0-9a-f]{1,16});b=([0-9a-f]{32});m=[0-9a-f]{1,16};t=[0-9a-f]{1,16};x=[0-9a-f]{1,16}$/;
const UINT = /^(?:0|[1-9][0-9]{0,19})$/;
const HEX32 = /^[0-9a-f]{32}$/;
const CONTROLLER_UNIT = /^gjc-successor-controller-[a-z0-9-]{1,80}\.service$/;
const LOSS_IDS = new Set([
  'e9bf28e6e834481bb6f48f548ad13606',
  'a596d6fe7bfa4994828e72309e95d61e',
]);
const UINT64_MAX = 18446744073709551615n;
const REQUIRED = Object.freeze([
  'MESSAGE', 'PRIORITY', 'UNIT', '_BOOT_ID', '_PID', '__CURSOR', '__MONOTONIC_TIMESTAMP', '__SEQNUM', '__SEQNUM_ID',
]);
const OPTIONAL = Object.freeze(['INVOCATION_ID', 'JOB_ID', 'JOB_RESULT', 'JOB_TYPE', 'MESSAGE_ID']);
const JSON_LIMITS = Object.freeze({ maxBytes: 16 << 20, maxDepth: 32, maxNodes: 200000 });
const CONTROL_CODES = new Set([
  ...Array.from({ length: 32 }, (_, value) => value),
  ...Array.from({ length: 33 }, (_, value) => value + 0x7f),
  0x2028, 0x2029,
]);
const ENVIRONMENT = Object.freeze({
  __proto__: null,
  SYSTEMD_LOG_LEVEL: 'debug', SYSTEMD_LOG_TARGET: 'console',
  LANG: 'C', LC_ALL: 'C', TZ: 'UTC', SYSTEMD_COLORS: '0', SYSTEMD_URLIFY: '0', SYSTEMD_PAGER: '', SYSTEMD_PAGERSECURE: '1',
});

function refuse() {
  const error = new Error(CODE);
  error.code = CODE;
  throw error;
}

function check(condition) {
  if (!condition) refuse();
}

function plain(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) && !types.isProxy(value) &&
    Object.getPrototypeOf(value) === Object.prototype;
}

function ownData(value, keys) {
  check(plain(value) && Reflect.ownKeys(value).length === keys.length);
  const result = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    check(descriptor && descriptor.enumerable && Object.hasOwn(descriptor, 'value'));
    result[key] = descriptor.value;
  }
  return result;
}

function arrayValues(value, limit) {
  check(Array.isArray(value) && !types.isProxy(value) && Object.getPrototypeOf(value) === Array.prototype);
  check(value.length <= limit);
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const length = descriptors.length?.value;
  check(Number.isSafeInteger(length) && length <= limit && Reflect.ownKeys(descriptors).length === length + 1);
  const result = [];
  for (let index = 0; index < length; index += 1) {
    const descriptor = descriptors[index];
    check(descriptor && descriptor.enumerable && Object.hasOwn(descriptor, 'value'));
    result.push(descriptor.value);
  }
  return result;
}

function request(value, withRecords) {
  const keys = ['fromCursor', 'bootId', 'controllerUnits', withRecords ? 'records' : 'notAfterNs'];
  const input = ownData(value, keys);
  check(typeof input.bootId === 'string' && BOOT.test(input.bootId));
  check(typeof input.fromCursor === 'string');
  const match = CURSOR.exec(input.fromCursor);
  const boot32 = input.bootId.replaceAll('-', '');
  check(match && match[3] === boot32);
  const fromSeq = BigInt(`0x${match[2]}`);
  check(fromSeq < UINT64_MAX);

  const controllerValues = arrayValues(input.controllerUnits, LINUX_SUCCESSOR_JOURNAL_RANGE_LIMITS.controllerUnits);
  const controllers = new Set();
  for (const unit of controllerValues) {
    check(typeof unit === 'string' && CONTROLLER_UNIT.test(unit) && unit !== LINUX_SUCCESSOR_JOURNAL_RANGE_DAEMON_UNIT &&
      !controllers.has(unit));
    controllers.add(unit);
  }

  let records, notAfterNs;
  if (withRecords) records = arrayValues(input.records, LINUX_SUCCESSOR_JOURNAL_RANGE_LIMITS.records);
  else {
    check(typeof input.notAfterNs === 'string' && UINT.test(input.notAfterNs));
    notAfterNs = BigInt(input.notAfterNs);
  }
  return { bootId: input.bootId, boot32, fromCursor: input.fromCursor, fromSeq, seqnumId: match[1], controllers, records,
    notAfterNs };
}

function cursor(value, expectedDomain, expectedBoot) {
  check(typeof value === 'string');
  const match = CURSOR.exec(value);
  check(match && match[1] === expectedDomain && match[3] === expectedBoot);
  const sequence = BigInt(`0x${match[2]}`);
  return { sequence, text: value };
}

function rowField(row, key) {
  check(plain(row));
  const descriptor = Object.getOwnPropertyDescriptor(row, key);
  if (!descriptor) return { present: false, value: undefined };
  check(descriptor.enumerable && Object.hasOwn(descriptor, 'value'));
  return { present: true, value: descriptor.value };
}

function sequenceOf(row, input) {
  const seqnumId = rowField(row, '__SEQNUM_ID');
  const seqnum = rowField(row, '__SEQNUM');
  const boot = rowField(row, '_BOOT_ID');
  const rowCursor = rowField(row, '__CURSOR');
  check(seqnumId.present && seqnum.present && boot.present && rowCursor.present);
  check(typeof seqnumId.value === 'string' && seqnumId.value === input.seqnumId);
  check(typeof seqnum.value === 'string' && UINT.test(seqnum.value));
  const sequence = BigInt(seqnum.value);
  check(sequence <= UINT64_MAX && typeof boot.value === 'string' && boot.value === input.boot32);
  const parsedCursor = cursor(rowCursor.value, input.seqnumId, input.boot32);
  check(parsedCursor.sequence === sequence);
  return { sequence, cursor: parsedCursor.text };
}

function stringValue(row, key, required = false) {
  const field = rowField(row, key);
  check(!required || field.present);
  if (!field.present) return undefined;
  check(typeof field.value === 'string');
  assertStrictText(field.value, key, 4096);
  return field.value;
}

function lossNotice(row) {
  const id = rowField(row, 'MESSAGE_ID');
  if (!id.present) return false;
  if (typeof id.value === 'string') return LOSS_IDS.has(id.value);
  const values = arrayValues(id.value, 64);
  check(values.length > 0 && values.every(value => typeof value === 'string'));
  return values.some(value => LOSS_IDS.has(value));
}

function selectedRow(row, input, allowedUnits) {
  const pid = rowField(row, '_PID');
  const unit = rowField(row, 'UNIT');
  if (pid.present) check(typeof pid.value === 'string');
  if (pid.value !== '1' || !unit.present) return null;
  check(typeof unit.value === 'string');
  if (!allowedUnits.has(unit.value)) return null;

  const selected = {};
  for (const key of REQUIRED) selected[key] = stringValue(row, key, true);
  for (const key of OPTIONAL) {
    const field = rowField(row, key);
    if (!field.present) continue;
    const value = stringValue(row, key, true);
    if (key === 'INVOCATION_ID' || key === 'MESSAGE_ID') check(HEX32.test(value));
    selected[key] = value;
  }
  check(/^[0-7]$/.test(selected.PRIORITY));
  check(selected._PID === '1' && selected._BOOT_ID === input.boot32 && selected.UNIT === unit.value);
  check(UINT.test(selected.__MONOTONIC_TIMESTAMP) && BigInt(selected.__MONOTONIC_TIMESTAMP) <= UINT64_MAX &&
    UINT.test(selected.__SEQNUM));
  check(selected.__SEQNUM_ID === input.seqnumId);
  return selected;
}

// Journal timestamps are whole microseconds, so allow the truncated remainder.
function loggedAfter(row, notAfterNs) {
  const logged = stringValue(row, '__MONOTONIC_TIMESTAMP', true);
  check(UINT.test(logged));
  return BigInt(logged) * 1000n > notAfterNs + 999n;
}

function project(input, records) {
  const allowedUnits = new Set([LINUX_SUCCESSOR_JOURNAL_RANGE_DAEMON_UNIT, ...input.controllers]);
  const selected = [];
  let expected = input.fromSeq + 1n;
  let lastCursor = input.fromCursor;
  let lossNotices = 0;

  for (const row of records) {
    const item = sequenceOf(row, input);
    check(item.sequence === expected && expected <= UINT64_MAX);
    expected += 1n;
    lastCursor = item.cursor;
    if (lossNotice(row)) lossNotices += 1;
    const record = selectedRow(row, input, allowedUnits);
    if (record) selected.push(record);
  }

  const count = records.length;
  check(count <= LINUX_SUCCESSOR_JOURNAL_RANGE_LIMITS.records);
  const lastSeq = expected - 1n;
  return {
    fromCursor: input.fromCursor,
    toCursor: lastCursor,
    range: {
      seqnumId: input.seqnumId,
      firstSeqnum: String(input.fromSeq + 1n),
      lastSeqnum: String(lastSeq),
      count,
      lossNotices,
    },
    records: selected,
  };
}

export function projectLinuxSuccessorJournalRange(value) {
  try {
    const input = request(value, true);
    return project(input, input.records);
  } catch {
    refuse();
  }
}

function parseJournalOutput(stdout) {
  check(Buffer.isBuffer(stdout) && stdout.length <= LINUX_SUCCESSOR_JOURNAL_RANGE_LIMITS.outputBytes);
  if (stdout.length === 0) return [];
  const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(stdout);
  check(text.endsWith('\n'));
  const lines = text.slice(0, -1).split('\n');
  check(lines.length <= LINUX_SUCCESSOR_JOURNAL_RANGE_LIMITS.records && lines.every(line => line.length > 0));
  return lines.map(line => parseStrictJson(line, JSON_LIMITS, { allowedValueControlCodes: CONTROL_CODES }));
}

// Pinned systemd 255 diagnostics. Closing a journal normally removes the
// directory watches. Unknown diagnostics, including shortened index searches,
// must not be interpreted as a complete read.
export function checkSuccessorJournalDiagnostics(log, boot32) {
  const lines = log.split('\n');
  check(lines.pop() === '');
  let opened = false;
  for (const line of lines) {
    if (/^File \/(?:run|var)\/log\/journal\/[a-f0-9]{32}\/[a-zA-Z0-9@_.-]+\.journal~? added\.$/.test(line)) {
      opened = true;
      continue;
    }
    check(/^(?:Root directory|Directory) \/(?:run|var)\/log\/journal(?:\/[a-f0-9]{32})?\/? (?:added|removed)\.$/.test(line) ||
      /^Considering (?:root )?directory '\/(?:run|var)\/log\/journal(?:\/[a-f0-9]{32})?\/?'\.$/.test(line) ||
      /^mmap cache statistics: \d+ category cache hit, \d+ window list hit, \d+ miss$/.test(line) ||
      line === 'Journal effective settings seal=no keyed_hash=yes compress=ZSTD compress_threshold_bytes=8B' ||
      line === `Journal filter: _BOOT_ID=${boot32}` ||
      line === '/var/log/journal/ is on root file system, not relinquishing access to /var.' ||
      line === '/var/log/journal/ is not on the root file system, relinquishing access to it.');
  }
  check(opened);
}

function readRange(input, selector, deadline) {
  const args = [
    '--quiet', '--no-pager', '--output=json', '--all',
    `--boot=${input.boot32}`, selector,
  ];
  const timeout = Math.floor(deadline - performance.now());
  check(timeout > 0);
  let result;
  try {
    result = spawnSync(JOURNALCTL, args, {
      cwd: '/', shell: false, env: ENVIRONMENT, encoding: 'buffer',
      timeout, killSignal: 'SIGKILL',
      maxBuffer: LINUX_SUCCESSOR_JOURNAL_RANGE_LIMITS.outputBytes, windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch {
    refuse();
  }

  try {
    check(result && result.error === undefined && result.status === 0 && result.signal === null);
    check(Buffer.isBuffer(result.stdout) && Buffer.isBuffer(result.stderr));
    // systemd 255 can silently skip an unreadable file even with exit 0.
    // Require proof that debug logging is active on *both* reads. Never
    // forward the raw diagnostics or retry against a smaller journal.
    const log = new TextDecoder('utf-8', { fatal: true }).decode(result.stderr);
    checkSuccessorJournalDiagnostics(log, input.boot32);
    return parseJournalOutput(result.stdout);
  } catch {
    refuse();
  }
}

export function collectLinuxSuccessorJournalRange(value) {
  try {
    const input = request(value, false);
    const deadline = performance.now() + LINUX_SUCCESSOR_JOURNAL_RANGE_LIMITS.deadlineMs;
    // Pin the upper bound first. Inclusive seek must reproduce the previous
    // cursor exactly, even for an empty interval or a rotated journal.
    const tail = readRange(input, '--lines=1', deadline);
    check(tail.length === 1);
    const end = sequenceOf(tail[0], input);
    const distance = end.sequence - input.fromSeq;
    check(distance >= 0n && distance < BigInt(LINUX_SUCCESSOR_JOURNAL_RANGE_LIMITS.records));
    const rows = readRange(input, `--cursor=${input.fromCursor}`, deadline);
    check(rows.length > Number(distance) && sequenceOf(rows[0], input).cursor === input.fromCursor);
    const complete = rows.slice(1, Number(distance) + 1);
    const whole = project(input, complete);
    check(whole.toCursor === end.cursor);
    // This read starts after the sample's clock. Leave the first later row and
    // everything behind it to the next excerpt, which resumes at this cursor.
    const late = complete.findIndex(row => loggedAfter(row, input.notAfterNs));
    const projected = late < 0 ? whole : project(input, complete.slice(0, late));
    check(performance.now() <= deadline);
    return projected;
  } catch {
    refuse();
  }
}
