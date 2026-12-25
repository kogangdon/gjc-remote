// Read-only Linux x64 sampler for the sampled successor evidence profile.
// Call createLinuxSuccessorObserver before G1, then call sampleFence as soon
// as G1 installation returns. This module has no CLI or evidence-file policy:
// its caller supplies the one durable append operation for the whole chain.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  constants as fsConstants, lstatSync, openSync, closeSync, readFileSync, readlinkSync, fstatSync,
} from 'node:fs';
import { types } from 'node:util';
import { assertStrictText, parseStrictJson } from '../shared/strict-json.js';
import {
  LINUX_SUCCESSOR_EVIDENCE_PROFILE, linuxSuccessorEvidenceDigest,
} from './linux-successor-evidence.mjs';
import {
  checkSuccessorJournalDiagnostics, collectLinuxSuccessorJournalRange, LINUX_SUCCESSOR_JOURNAL_RANGE_DAEMON_UNIT,
  LINUX_SUCCESSOR_JOURNAL_RANGE_LIMITS, projectLinuxSuccessorJournalRange,
} from './linux-successor-journal-range.mjs';

export const LINUX_SUCCESSOR_OBSERVER_LIMITS = Object.freeze({
  commandTimeoutMs: 5000,
  settleMs: 1000,
  managerOutputBytes: 64 * 1024,
  recordBytes: 1 << 20,
  objectBytes: 1 << 20,
});

const CODE = 'LINUX_SUCCESSOR_OBSERVER_REFUSED';
const ZERO = '0'.repeat(64);
const BOOT = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const HEX32 = /^[a-f0-9]{32}$/;
const HEX64 = /^[a-f0-9]{64}$/;
const UINT = /^(?:0|[1-9][0-9]{0,19})$/;
const CURSOR = /^s=([0-9a-f]{32});i=([0-9a-f]{1,16});b=([0-9a-f]{32});m=[0-9a-f]{1,16};t=[0-9a-f]{1,16};x=[0-9a-f]{1,16}$/;
const U64 = 18446744073709551615n;
const UINT32_MAX = 0xffffffff;
const MAX_RECORDS = LINUX_SUCCESSOR_JOURNAL_RANGE_LIMITS.records;
const CONTROLLER_CODES = new Set([
  ...Array.from({ length: 32 }, (_, value) => value),
  ...Array.from({ length: 33 }, (_, value) => value + 0x7f),
  0x2028, 0x2029,
]);
const CLOCK_FIELDS = ['monotonicNs', 'boottimeNs', 'monotonicAfterNs'];
const ENVELOPE = [
  'schemaVersion', 'profile', 'index', 'previous', 'kind', 'bootId', 'sampler', ...CLOCK_FIELDS,
];
const MANAGER = [
  'ActiveState', 'ControlGroup', 'ExecMainCode', 'ExecMainPID', 'ExecMainStartTimestampMonotonic',
  'ExecMainStatus', 'InvocationID', 'LoadState', 'MainPID', 'NRestarts', 'NeedDaemonReload', 'Restart', 'Result',
  'SubState', 'UnitFileState',
];
const MANAGER_NUMBERS = [
  'ExecMainCode', 'ExecMainPID', 'ExecMainStartTimestampMonotonic', 'ExecMainStatus', 'MainPID', 'NRestarts',
];
const SAMPLE_KEYS = ['manager', 'managerLogLevel', 'unitLogLevelMax', 'process', 'cgroupExists', 'objects'];
const EXTRA_KEYS = Object.freeze({
  'registry-stop': ['request', 'response'],
  'registry-retire': ['request', 'response'],
  g1: ['anchorFingerprint', 'physicalFingerprint', 'fenceHeadSha256', 'daemon'],
  checkpoint: ['point', 'anchorFingerprint', 'headFingerprint', 'pendingFingerprint', 'fenceHeadSha256', 'transaction',
    'stopCommitment', 'stopExpectedAtNs', 'predecessor'],
  handover: ['point', 'transaction', 'delegationSha256', 'checkpointHeadFingerprint', 'checkpointFenceHeadSha256', 'predecessor'],
  'controller-retirement': ['point', 'predecessor', 'loadState', 'activeState', 'mainPid', 'process', 'cgroupExists', 'eventSeqnum'],
  'step-fence': ['nextEntryPosition', 'previousJournalFingerprint', 'fenceHeadSha256'],
  'publication-revalidation': ['point', 'mode', 'transaction', 'reservationFingerprint', 'current', 'candidate',
    'fenceHeadSha256'],
});
const OBJECT_KEYS = ['dropin', 'enablementLink', 'template'];
const FACT_KEYS = ['dev', 'ino', 'mode', 'uid', 'sha256'];
const JOURNAL_REQUIRED = [
  'MESSAGE', 'PRIORITY', 'UNIT', '_BOOT_ID', '_PID', '__CURSOR', '__MONOTONIC_TIMESTAMP', '__SEQNUM', '__SEQNUM_ID',
];
const JOURNAL_OPTIONAL = ['INVOCATION_ID', 'JOB_ID', 'JOB_RESULT', 'JOB_TYPE', 'MESSAGE_ID'];
const RECORD_LIMITS = Object.freeze({ maxBytes: 1 << 20, maxDepth: 16, maxNodes: 200000 });
const JSON_LIMITS = Object.freeze({ maxBytes: 16 << 20, maxDepth: 32, maxNodes: 200000 });
const SYSTEMCTL = '/usr/bin/systemctl';
const JOURNALCTL = '/usr/bin/journalctl';
const PYTHON = '/usr/bin/python3';
const SYSTEMD_ROOT = '/etc/systemd/system';
const CGROUP_ROOT = '/sys/fs/cgroup';
const UNIT = LINUX_SUCCESSOR_JOURNAL_RANGE_DAEMON_UNIT;
const UNIT_TEMPLATE = `${SYSTEMD_ROOT}/gjc-remote-daemon@.service`;
const SERVICE_KEY = UNIT.slice('gjc-remote-daemon@'.length, -'.service'.length);
const UNIT_DROPIN = `${SYSTEMD_ROOT}/${UNIT}.d/50-gjc-release.conf`;
const ENABLEMENT_LINK = `${SYSTEMD_ROOT}/multi-user.target.wants/${UNIT}`;
const EXPECTED_CGROUP = `/system.slice/${UNIT}`;
// A reading preempted between its brackets is discarded and taken again.
const CLOCK_SCRIPT = `from time import clock_gettime_ns as now, CLOCK_MONOTONIC as mono, CLOCK_BOOTTIME as boot
for _ in range(100):
  a, b, c = now(mono), now(boot), now(mono)
  if c - a <= 10000: break
print(a, b, c)`;
const ENVIRONMENT = Object.freeze({
  __proto__: null,
  LANG: 'C', LC_ALL: 'C', TZ: 'UTC', SYSTEMD_COLORS: '0', SYSTEMD_URLIFY: '0',
  SYSTEMD_PAGER: '', SYSTEMD_PAGERSECURE: '1',
});
const JOURNAL_ENVIRONMENT = Object.freeze({ __proto__: null, ...ENVIRONMENT,
  SYSTEMD_LOG_LEVEL: 'debug', SYSTEMD_LOG_TARGET: 'console' });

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

function copyJson(value, state = { nodes: 0 }, depth = 0) {
  check(++state.nodes <= RECORD_LIMITS.maxNodes && depth <= RECORD_LIMITS.maxDepth);
  if (value === null || typeof value === 'boolean') return value;
  if (typeof value === 'string') {
    check(Buffer.byteLength(value, 'utf8') <= RECORD_LIMITS.maxBytes);
    assertStrictText(value);
    return value;
  }
  if (typeof value === 'number') {
    check(Number.isSafeInteger(value));
    return value;
  }
  check(typeof value === 'object' && value !== null && !types.isProxy(value));
  if (Array.isArray(value)) {
    check(Object.getPrototypeOf(value) === Array.prototype && value.length <= MAX_RECORDS * 16 &&
      Reflect.ownKeys(value).length === value.length + 1);
    const result = [];
    for (let index = 0; index < value.length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
      check(descriptor && descriptor.enumerable && Object.hasOwn(descriptor, 'value'));
      result.push(copyJson(descriptor.value, state, depth + 1));
    }
    return result;
  }
  check(Object.getPrototypeOf(value) === Object.prototype);
  const keys = Reflect.ownKeys(value);
  check(keys.every(key => typeof key === 'string'));
  const result = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    check(descriptor && descriptor.enumerable && Object.hasOwn(descriptor, 'value'));
    Object.defineProperty(result, key, {
      value: copyJson(descriptor.value, state, depth + 1), enumerable: true, writable: true, configurable: true,
    });
  }
  check(Buffer.byteLength(JSON.stringify(result), 'utf8') <= RECORD_LIMITS.maxBytes);
  return result;
}

function deepFreeze(value) {
  if (value && typeof value === 'object') {
    for (const child of Object.values(value)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
}

function decimal(value) {
  check(typeof value === 'string' && UINT.test(value));
  const number = BigInt(value);
  check(number <= U64);
  return number;
}

function parseCursor(value, bootId) {
  check(typeof value === 'string');
  const match = CURSOR.exec(value);
  check(match && match[3] === bootId.replaceAll('-', ''));
  return { domain: match[1], sequence: BigInt(`0x${match[2]}`) };
}

function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function validSampler(value) {
  const sampler = ownData(value, ['pid', 'startTicks']);
  check(Number.isSafeInteger(sampler.pid) && sampler.pid >= 1 && sampler.pid <= UINT32_MAX &&
    typeof sampler.startTicks === 'string' && /^[1-9][0-9]{0,19}$/.test(sampler.startTicks));
  return sampler;
}

function validateFacts(value) {
  if (value === null) return;
  const facts = ownData(value, FACT_KEYS);
  for (const key of ['dev', 'ino', 'mode', 'uid']) decimal(facts[key]);
  check(typeof facts.sha256 === 'string' && HEX64.test(facts.sha256));
}

const epochOf = (manager, process) => `${manager.InvocationID}:${process.pid}:${process.startTicks}`;

// `stoppingEpoch` names the one process whose stop is announced but not yet
// seen to end. PID 1 reports it as deactivating until it exits.
function validateSample(value, stoppingEpoch = null) {
  const sample = ownData(value, SAMPLE_KEYS);
  const manager = ownData(sample.manager, MANAGER);
  for (const key of MANAGER) check(typeof manager[key] === 'string' && manager[key].length <= 256);
  for (const key of MANAGER_NUMBERS) decimal(manager[key]);
  check(/^(?:[0-9a-f]{32})?$/.test(manager.InvocationID));
  check(sample.managerLogLevel === 'info' && sample.unitLogLevelMax === '-1' &&
    sample.cgroupExists === (sample.process !== null));
  check(manager.Result === 'success');

  let process = null;
  if (sample.process !== null) {
    process = ownData(sample.process, ['pid', 'startTicks']);
    check(Number.isSafeInteger(process.pid) && process.pid >= 1 && process.pid <= UINT32_MAX &&
      typeof process.startTicks === 'string' && /^[1-9][0-9]{0,19}$/.test(process.startTicks));
    const running = manager.ActiveState === 'active' && manager.SubState === 'running';
    const terminating = manager.ActiveState === 'deactivating' && manager.SubState === 'stop-sigterm' &&
      stoppingEpoch === epochOf(manager, process);
    check(manager.LoadState === 'loaded' && (running || terminating) &&
      manager.MainPID === String(process.pid) && manager.ExecMainPID === String(process.pid) &&
      manager.ControlGroup === EXPECTED_CGROUP);
  } else {
    check(manager.MainPID === '0' && manager.ActiveState === 'inactive' && manager.SubState === 'dead' &&
      (manager.LoadState === 'loaded' || manager.LoadState === 'not-found'));
    if (manager.LoadState === 'not-found') {
      check(manager.InvocationID === '' && manager.ExecMainPID === '0' &&
        manager.ExecMainStartTimestampMonotonic === '0' && manager.ControlGroup === '' && manager.UnitFileState === '');
    }
  }

  const objects = ownData(sample.objects, OBJECT_KEYS);
  for (const key of OBJECT_KEYS) validateFacts(objects[key]);
  return { manager, managerLogLevel: sample.managerLogLevel, unitLogLevelMax: sample.unitLogLevelMax,
    process, cgroupExists: sample.cgroupExists, objects };
}

function validateExcerpt(value, fromCursor, bootId, controllerUnits, sampledNs) {
  const excerpt = copyJson(ownData(value, ['fromCursor', 'toCursor', 'range', 'records']));
  check(excerpt.fromCursor === fromCursor && Array.isArray(excerpt.records) &&
    excerpt.records.length <= MAX_RECORDS);
  const before = parseCursor(excerpt.fromCursor, bootId);
  const after = parseCursor(excerpt.toCursor, bootId);
  const range = ownData(excerpt.range, ['seqnumId', 'firstSeqnum', 'lastSeqnum', 'count', 'lossNotices']);
  check(HEX32.test(range.seqnumId) && Number.isSafeInteger(range.count) && range.count >= 0 &&
    range.count < MAX_RECORDS && range.lossNotices === 0 && before.domain === range.seqnumId && after.domain === range.seqnumId);
  const first = decimal(range.firstSeqnum), last = decimal(range.lastSeqnum);
  check(first === before.sequence + 1n && last - before.sequence === BigInt(range.count));
  check(range.count === 0 ? last === before.sequence && excerpt.toCursor === excerpt.fromCursor : after.sequence === last);
  let previousSelected = before.sequence;
  for (const rowValue of excerpt.records) {
    const row = copyJson(rowValue);
    const keys = Object.keys(row);
    check(JOURNAL_REQUIRED.every(key => keys.includes(key)) &&
      keys.every(key => JOURNAL_REQUIRED.includes(key) || JOURNAL_OPTIONAL.includes(key)));
    for (const key of keys) check(typeof row[key] === 'string' && row[key].length <= 4096);
    const sequence = decimal(row.__SEQNUM);
    const parsed = parseCursor(row.__CURSOR, bootId);
    check((row.UNIT === UNIT || controllerUnits.includes(row.UNIT)) && row._PID === '1' && row._BOOT_ID === bootId.replaceAll('-', '') &&
      row.__SEQNUM_ID === range.seqnumId && sequence > previousSelected && sequence <= last &&
      parsed.domain === range.seqnumId && parsed.sequence === sequence && /^[0-7]$/.test(row.PRIORITY));
    check(decimal(row.__MONOTONIC_TIMESTAMP) * 1000n <= decimal(sampledNs) + 999n);
    previousSelected = sequence;
    for (const key of ['INVOCATION_ID', 'MESSAGE_ID']) {
      check(row[key] === undefined || HEX32.test(row[key]));
    }
  }
  return { fromCursor: excerpt.fromCursor, toCursor: excerpt.toCursor, range, records: excerpt.records.map(row => copyJson(row)) };
}

function validateRecordEnvelope(record, state, clock) {
  const value = copyJson(record);
  check(plain(value));
  const fields = {};
  for (const key of ENVELOPE) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    check(descriptor && descriptor.enumerable && Object.hasOwn(descriptor, 'value'));
    fields[key] = descriptor.value;
  }
  check(fields.schemaVersion === 1 && fields.profile === LINUX_SUCCESSOR_EVIDENCE_PROFILE &&
    fields.index === state.index && fields.previous === state.head && fields.bootId === state.bootId &&
    typeof fields.kind === 'string' && Object.hasOwn(EXTRA_KEYS, fields.kind) &&
    CLOCK_FIELDS.every(key => fields[key] === clock[key]) &&
    sameSampler(fields.sampler, state.sampler));
  const expected = [...ENVELOPE, ...EXTRA_KEYS[fields.kind]];
  check(Reflect.ownKeys(value).length === expected.length && expected.every(key => Object.hasOwn(value, key)) &&
    Buffer.byteLength(JSON.stringify(value), 'utf8') <= LINUX_SUCCESSOR_OBSERVER_LIMITS.recordBytes);
  validateClockValues(clock, state);
  return value;
}

function sameSampler(left, right) {
  const value = validSampler(left);
  return value.pid === right.pid && value.startTicks === right.startTicks;
}

function validateClockValues(clock, state) {
  const monotonic = decimal(clock.monotonicNs);
  const boottime = decimal(clock.boottimeNs);
  const after = decimal(clock.monotonicAfterNs);
  check(after >= monotonic && after - monotonic <= 10000n &&
    (state.lastMonotonic === null || monotonic >= state.lastMonotonic));
  const lower = state.lastOffset ?? 0n;
  const offset = boottime - after > lower ? boottime - after : lower;
  check(offset <= boottime - monotonic);
  return { after, offset };
}

function fixedCommand(program, args, outputBytes) {
  let result;
  try {
    result = spawnSync(program, args, {
      cwd: '/', shell: false, env: program === JOURNALCTL ? JOURNAL_ENVIRONMENT : ENVIRONMENT, encoding: 'buffer',
      timeout: LINUX_SUCCESSOR_OBSERVER_LIMITS.commandTimeoutMs, killSignal: 'SIGKILL',
      maxBuffer: outputBytes, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch {
    refuse();
  }
  check(result && result.error === undefined && result.status === 0 && result.signal === null &&
    Buffer.isBuffer(result.stdout) && Buffer.isBuffer(result.stderr));
  return { stdout: result.stdout, stderr: result.stderr };
}

function decode(buffer, limit) {
  check(Buffer.isBuffer(buffer) && buffer.length <= limit);
  try { return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(buffer); }
  catch { refuse(); }
}

function readBootId() {
  let value;
  try { value = readFileSync('/proc/sys/kernel/random/boot_id', 'utf8'); }
  catch { refuse(); }
  value = value.trim();
  check(BOOT.test(value));
  return value;
}

// Null means the process is gone; every other failure is refused.
function procStartTicks(pid) {
  let text;
  try { text = readFileSync(`/proc/${pid}/stat`, 'utf8'); }
  catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ESRCH') return null;
    refuse();
  }
  check(Buffer.byteLength(text, 'utf8') <= 16 * 1024 && text.startsWith(`${pid} (`));
  const end = text.lastIndexOf(') ');
  check(end >= 0);
  const fields = text.slice(end + 2).trim().split(/\s+/);
  check(fields.length >= 20 && /^[1-9][0-9]{0,19}$/.test(fields[19]));
  return fields[19];
}

function readProcStartTicks(pid) {
  const ticks = procStartTicks(pid);
  check(ticks !== null);
  return ticks;
}

function readClockPair() {
  const { stdout, stderr } = fixedCommand(PYTHON, ['-I', '-S', '-c', CLOCK_SCRIPT], 256);
  check(stderr.length === 0);
  const text = decode(stdout, 256);
  const match = /^([0-9]{1,20}) ([0-9]{1,20}) ([0-9]{1,20})\n$/.exec(text);
  check(match);
  const pair = { monotonicNs: match[1], boottimeNs: match[2], monotonicAfterNs: match[3] };
  validateClockValues(pair, { lastMonotonic: null, lastOffset: null });
  return pair;
}

function readJournalOutput(stdout) {
  const text = decode(stdout, LINUX_SUCCESSOR_JOURNAL_RANGE_LIMITS.outputBytes);
  check(text.length > 0 && text.endsWith('\n'));
  const lines = text.slice(0, -1).split('\n');
  check(lines.length === 1 && lines[0].length > 0);
  try { return parseStrictJson(lines[0], JSON_LIMITS, { allowedValueControlCodes: CONTROLLER_CODES }); }
  catch { refuse(); }
}

function readInitialCursor(bootId) {
  const { stdout, stderr } = fixedCommand(JOURNALCTL, [
    '--quiet', '--no-pager', '--output=json', '--all', `--boot=${bootId.replaceAll('-', '')}`, '--lines=1',
  ], LINUX_SUCCESSOR_JOURNAL_RANGE_LIMITS.outputBytes);
  let log;
  try { log = new TextDecoder('utf-8', { fatal: true }).decode(stderr); }
  catch { refuse(); }
  checkSuccessorJournalDiagnostics(log, bootId.replaceAll('-', ''));
  const row = readJournalOutput(stdout);
  check(plain(row) && typeof row.__SEQNUM === 'string' && UINT.test(row.__SEQNUM));
  const sequence = BigInt(row.__SEQNUM);
  check(sequence > 0n && sequence < U64 && typeof row.__SEQNUM_ID === 'string' && HEX32.test(row.__SEQNUM_ID));
  const fromCursor = `s=${row.__SEQNUM_ID};i=${(sequence - 1n).toString(16)};b=${bootId.replaceAll('-', '')};m=1;t=2;x=3`;
  try {
    projectLinuxSuccessorJournalRange({ fromCursor, bootId, controllerUnits: [], records: [row] });
  } catch { refuse(); }
  return row.__CURSOR;
}

function runSystemctl(args, maximum = LINUX_SUCCESSOR_OBSERVER_LIMITS.managerOutputBytes) {
  const result = fixedCommand(SYSTEMCTL, ['--system', '--no-pager', '--no-ask-password', ...args], maximum);
  check(result.stderr.length === 0);
  return decode(result.stdout, maximum);
}

function readManager() {
  const properties = [...MANAGER, 'LogLevelMax'];
  const text = runSystemctl(['show', UNIT, `--property=${properties.join(',')}`]);
  const lines = text.endsWith('\n') ? text.slice(0, -1).split('\n') : text.split('\n');
  check(lines.length === properties.length);
  const result = {};
  for (const line of lines) {
    const separator = line.indexOf('=');
    check(separator > 0);
    const key = line.slice(0, separator);
    check(properties.includes(key) && !Object.hasOwn(result, key));
    result[key] = line.slice(separator + 1);
  }
  check(MANAGER.every(key => Object.hasOwn(result, key)) && Object.hasOwn(result, 'LogLevelMax'));
  const unitLogLevelMax = result.LogLevelMax;
  delete result.LogLevelMax;
  return { manager: result, unitLogLevelMax };
}

function readManagerLogLevel() {
  const text = runSystemctl(['log-level'], 1024);
  const value = text.endsWith('\n') ? text.slice(0, -1) : text;
  check(value.length > 0 && !/[\r\n]/.test(value));
  return value;
}

function statFacts(path) {
  try { return lstatSync(path, { bigint: true }); }
  catch (error) {
    if (error?.code === 'ENOENT') return null;
    refuse();
  }
}

function statIdentity(left, right) {
  return left.dev === right.dev && left.ino === right.ino && left.mode === right.mode && left.uid === right.uid;
}

function objectFacts(path, expectedKind) {
  const before = statFacts(path);
  if (before === null) return null;
  const isLink = (before.mode & 0o170000n) === 0o120000n;
  const isFile = (before.mode & 0o170000n) === 0o100000n;
  check(expectedKind === 'file' ? isFile : expectedKind === 'symlink' && isLink);
  let bytes;
  if (isLink) {
    try { bytes = readlinkSync(path, { encoding: 'buffer' }); }
    catch { refuse(); }
    check(Buffer.isBuffer(bytes) && bytes.length <= LINUX_SUCCESSOR_OBSERVER_LIMITS.objectBytes);
    const after = statFacts(path);
    check(after !== null && statIdentity(before, after));
  } else {
    check(before.size <= BigInt(LINUX_SUCCESSOR_OBSERVER_LIMITS.objectBytes));
    let descriptor;
    try { descriptor = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_CLOEXEC); }
    catch { refuse(); }
    try {
      const opened = fstatSync(descriptor, { bigint: true });
      check(statIdentity(before, opened) && (opened.mode & 0o170000n) === 0o100000n);
      try { bytes = readFileSync(descriptor); }
      catch { refuse(); }
      check(bytes.length <= LINUX_SUCCESSOR_OBSERVER_LIMITS.objectBytes);
      const after = fstatSync(descriptor, { bigint: true });
      const named = statFacts(path);
      check(statIdentity(opened, after) && named !== null && statIdentity(after, named) &&
        opened.size === after.size && opened.mtimeNs === after.mtimeNs && opened.ctimeNs === after.ctimeNs);
    } finally {
      try { closeSync(descriptor); } catch { refuse(); }
    }
  }
  return {
    dev: String(before.dev), ino: String(before.ino), mode: String(before.mode), uid: String(before.uid), sha256: sha256(bytes),
  };
}

function cgroupExists(manager) {
  check(manager.ControlGroup === '' || manager.ControlGroup === EXPECTED_CGROUP);
  try {
    const status = lstatSync(`${CGROUP_ROOT}${EXPECTED_CGROUP}`);
    check(status.isDirectory());
    return true;
  }
  catch (error) {
    if (error?.code === 'ENOENT') return false;
    refuse();
  }
}

// The manager, /proc and the cgroup are separate reads and can disagree while a
// process exits. Return null for such a mixed view instead of recording it.
function readSampleOnce() {
  const { manager, unitLogLevelMax } = readManager();
  const managerLogLevel = readManagerLogLevel();
  let process = null;
  if (manager.MainPID !== '0') {
    check(/^[1-9][0-9]{0,9}$/.test(manager.MainPID));
    const pid = Number(manager.MainPID);
    check(Number.isSafeInteger(pid) && pid <= UINT32_MAX);
    const startTicks = procStartTicks(pid);
    if (startTicks === null) return null;
    process = { pid, startTicks };
  }
  const exists = cgroupExists(manager);
  if (exists !== (process !== null) || (process === null && manager.ActiveState === 'deactivating')) return null;
  const objects = {
    dropin: objectFacts(UNIT_DROPIN, 'file'),
    enablementLink: objectFacts(ENABLEMENT_LINK, 'symlink'),
    template: objectFacts(UNIT_TEMPLATE, 'file'),
  };
  return { manager, managerLogLevel, unitLogLevelMax, process, cgroupExists: exists, objects };
}

export function settleLinuxSuccessorSample(readOnce, now = () => performance.now()) {
  const deadline = now() + LINUX_SUCCESSOR_OBSERVER_LIMITS.settleMs;
  for (;;) {
    const sample = readOnce();
    if (sample !== null) return sample;
    check(now() < deadline);
  }
}

function readSample() {
  return settleLinuxSuccessorSample(readSampleOnce);
}

function liveSource() {
  check(process.platform === 'linux' && process.arch === 'x64');
  check(SERVICE_KEY.length > 0);
  return Object.freeze({
    readBootId,
    readSampler(pid) { return { pid, startTicks: readProcStartTicks(pid) }; },
    readCursor: readInitialCursor,
    readClocks: readClockPair,
    readSample,
    readJournalRange(fromCursor, bootId, controllerUnits, notAfterNs) {
      return collectLinuxSuccessorJournalRange({ fromCursor, bootId, controllerUnits, notAfterNs });
    },
  });
}

function exactSource(value) {
  const source = ownData(value, ['readBootId', 'readSampler', 'readCursor', 'readClocks', 'readSample', 'readJournalRange']);
  check(Object.values(source).every(method => typeof method === 'function'));
  return source;
}

function observerOptions(value) {
  if (value === undefined) return {};
  check(plain(value));
  const keys = Reflect.ownKeys(value);
  check(keys.every(key => key === 'append' || key === 'source' || key === 'predecessorUnit'));
  const result = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    check(descriptor && descriptor.enumerable && Object.hasOwn(descriptor, 'value'));
    result[key] = descriptor.value;
  }
  return result;
}

function makeObserverRecord(state, kind, payload, clock) {
  const fields = copyJson(payload);
  check(plain(fields) && !ENVELOPE.some(key => Object.hasOwn(fields, key)));
  const record = {
    schemaVersion: 1, profile: LINUX_SUCCESSOR_EVIDENCE_PROFILE, index: state.index, previous: state.head,
    kind, bootId: state.bootId, sampler: { ...state.sampler }, ...clock,
    ...fields,
  };
  check(Buffer.byteLength(JSON.stringify(record), 'utf8') <= LINUX_SUCCESSOR_OBSERVER_LIMITS.recordBytes);
  return deepFreeze(record);
}

/**
 * Fix the boot, this process identity and the last PID 1 journal cursor before
 * G1. The caller must invoke sampleFence immediately after G1 installation.
 * `append(record, expected)` must compare the current durable chain head with
 * expected.previousHeadSha256, append exactly this record to that same chain,
 * make it durable, and return {previousHeadSha256, headSha256, durable: true}.
 * The observer starts at the empty-chain digest and has no file/CLI policy.
 *
 * A custom `source` is an injection seam for synthetic tests. The default
 * source performs real Linux x64 observations and requires systemd 255-style
 * journal diagnostics plus /usr/bin/python3 with CLOCK_BOOTTIME support.
 */
export function createLinuxSuccessorObserver(input) {
  try {
    const options = observerOptions(input);
    const append = options.append;
    check(typeof append === 'function' && !types.isProxy(append));
    const source = exactSource(options.source === undefined ? liveSource() : options.source);
    const bootId = source.readBootId();
    check(typeof bootId === 'string' && BOOT.test(bootId));
    const sampler = validSampler(source.readSampler(process.pid));
    check(sampler.pid === process.pid);
    const initialCursor = source.readCursor(bootId);
    // Only the originally delegated controller can become a predecessor.
    const controllerUnits = Object.freeze(Object.hasOwn(options, 'predecessorUnit') ? [options.predecessorUnit] : []);
    projectLinuxSuccessorJournalRange({ fromCursor: initialCursor, bootId, controllerUnits, records: [] });

    const state = {
      bootId, sampler: Object.freeze({ ...sampler }), lastCursor: initialCursor,
      head: ZERO, index: 0, lastMonotonic: null, lastOffset: null,
      waitingForExcerpt: false, failed: false, busy: false, epoch: null, stoppingEpoch: null,
    };
    const clockTokens = new WeakMap();

    function makeClockToken() {
      check(!state.failed && !state.busy);
      assertFixedSampler();
      const value = source.readClocks();
      const clock = ownData(value, CLOCK_FIELDS);
      validateClockValues(clock, state);
      const token = Object.freeze({ ...clock });
      clockTokens.set(token, { ...clock, used: false });
      return token;
    }

    function assertFixedSampler() {
      check(source.readBootId() === state.bootId);
      const observed = validSampler(source.readSampler(state.sampler.pid));
      check(observed.pid === state.sampler.pid && observed.startTicks === state.sampler.startTicks);
    }

    async function appendOwned(record) {
      const { after, offset } = validateClockValues(record, state);
      const previousHeadSha256 = state.head;
      const headSha256 = linuxSuccessorEvidenceDigest(record);
      check(record.previous === previousHeadSha256);
      let result;
      try {
        result = await append(record, Object.freeze({ previousHeadSha256, proposedHeadSha256: headSha256 }));
      } catch { state.failed = true; refuse(); }
      try {
        const receipt = ownData(result, ['previousHeadSha256', 'headSha256', 'durable']);
        check(receipt.previousHeadSha256 === previousHeadSha256 && receipt.headSha256 === headSha256 && receipt.durable === true);
      } catch { state.failed = true; refuse(); }
      state.head = headSha256;
      state.index += 1;
      state.lastMonotonic = after;
      state.lastOffset = offset;
      if (record.kind === 'sample') {
        state.waitingForExcerpt = true;
        state.epoch = record.process === null ? null : epochOf(record.manager, record.process);
        if (record.process === null) state.stoppingEpoch = null;
      } else if (record.kind === 'excerpt') state.waitingForExcerpt = false;
      else if (record.kind === 'registry-stop') state.stoppingEpoch = state.epoch;
      return record;
    }

    async function sampleFence() {
      check(!state.failed && !state.busy && !state.waitingForExcerpt);
      state.busy = true;
      try {
        assertFixedSampler();
        const sample = validateSample(source.readSample(UNIT, state.bootId), state.stoppingEpoch);
        assertFixedSampler();
        const sampleClock = ownData(source.readClocks(), CLOCK_FIELDS);
        validateClockValues(sampleClock, state);
        const sampleRecord = makeObserverRecord(state, 'sample', sample, sampleClock);
        await appendOwned(sampleRecord);

        const excerptValue = source.readJournalRange(state.lastCursor, state.bootId, controllerUnits,
          sampleClock.monotonicNs);
        const excerpt = validateExcerpt(excerptValue, state.lastCursor, state.bootId, controllerUnits,
          sampleClock.monotonicNs);
        assertFixedSampler();
        const excerptClock = ownData(source.readClocks(), CLOCK_FIELDS);
        validateClockValues(excerptClock, state);
        const excerptRecord = makeObserverRecord(state, 'excerpt', excerpt, excerptClock);
        await appendOwned(excerptRecord);
        state.lastCursor = excerpt.toCursor;
        return deepFreeze({ sample: sampleRecord, excerpt: excerptRecord, headSha256: state.head });
      } catch {
        state.failed = true;
        refuse();
      } finally {
        state.busy = false;
      }
    }

    async function appendPreparedRecord(recordValue, token) {
      check(!state.failed && !state.busy && !state.waitingForExcerpt);
      const clock = clockTokens.get(token);
      check(clock && clock.used === false);
      const record = validateRecordEnvelope(recordValue, state, clock);
      clock.used = true;
      state.busy = true;
      try {
        assertFixedSampler();
        return await appendOwned(deepFreeze(record));
      }
      catch {
        state.failed = true;
        refuse();
      } finally {
        state.busy = false;
      }
    }

    return Object.freeze({
      bootId,
      sampler: state.sampler,
      initialCursor,
      sampleFence,
      observeClocks: makeClockToken,
      appendPreparedRecord,
      get headSha256() { return state.head; },
      get failed() { return state.failed; },
    });
  } catch { refuse(); }
}
