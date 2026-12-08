import childProcess from 'node:child_process';
import { REQUEST_LIMITS, serviceReceiptBytes } from '../native-control/src/service-cli.js';
import { parseStrictJsonBytes } from '../shared/strict-json.js';

const UNIT = 'gjc-remote-bot.service';
const FRAGMENT = `/etc/systemd/system/${UNIT}`;
const PROPERTIES = ['LoadState', 'ActiveState', 'SubState', 'FragmentPath', 'MainPID', 'UnitFileState', 'DropInPaths', 'NeedDaemonReload'];
const OBSERVATION_KEYS = ['load', 'active', 'sub', 'fragment', 'pid', 'unitFileState'];
const OBSERVATION_BYTES = 8_192;
const OBSERVATION_TIMEOUT_MS = 5_000;

function failure(code) {
  return Object.assign(new Error(code), { code });
}

function observationSnapshot(value) {
  try {
    if (value === null || typeof value !== 'object' || Object.getPrototypeOf(value) !== Object.prototype ||
        Reflect.ownKeys(value).length !== OBSERVATION_KEYS.length) throw failure('LINUX_STATUS_OBSERVATION_INVALID');
    const snapshot = {};
    for (const key of OBSERVATION_KEYS) {
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) throw failure('LINUX_STATUS_OBSERVATION_INVALID');
      snapshot[key] = descriptor.value;
    }
    if (!['load', 'active', 'sub', 'fragment', 'unitFileState'].every((key) => typeof snapshot[key] === 'string') ||
        !Number.isSafeInteger(snapshot.pid) || Object.is(snapshot.pid, -0) || snapshot.pid < 0 || snapshot.pid > 0x7fffffff) {
      throw failure('LINUX_STATUS_OBSERVATION_INVALID');
    }
    return snapshot;
  } catch {
    throw failure('LINUX_STATUS_OBSERVATION_INVALID');
  }
}

export function classifyBotObservation(observation) {
  const { load, active, sub, fragment, pid, unitFileState } = observationSnapshot(observation);
  // With --all, systemd show explicitly emits both empty properties for a
  // not-found unit. Neither a failed command nor a partial reply proves absence.
  if (load === 'not-found' && active === 'inactive' && sub === 'dead' &&
      fragment === '' && pid === 0 && unitFileState === '') return 'absent';
  if (load === 'loaded' && fragment === FRAGMENT && ['enabled', 'disabled'].includes(unitFileState)) {
    if (active === 'active' && sub === 'running' && pid > 0) return 'running';
    if (['inactive', 'failed'].includes(active) && sub === 'dead' && pid === 0) return 'stopped';
  }
  throw failure('LINUX_STATUS_OBSERVATION_INVALID');
}

function parseObservation(bytes) {
  try {
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    if (!text.endsWith('\n')) throw failure('LINUX_STATUS_OBSERVATION_INVALID');
    const lines = text.slice(0, -1).split('\n');
    if (lines.length !== PROPERTIES.length) throw failure('LINUX_STATUS_OBSERVATION_INVALID');
    const properties = {};
    for (const line of lines) {
      const separator = line.indexOf('=');
      const key = line.slice(0, separator);
      const value = line.slice(separator + 1);
      if (separator < 0 || !PROPERTIES.includes(key) || Object.hasOwn(properties, key) || /[\x00-\x1f\x7f-\x9f]/.test(value)) {
        throw failure('LINUX_STATUS_OBSERVATION_INVALID');
      }
      properties[key] = value;
    }
    if (!PROPERTIES.every((key) => Object.hasOwn(properties, key)) ||
        properties.DropInPaths !== '' || properties.NeedDaemonReload !== 'no' ||
        !/^(?:0|[1-9][0-9]{0,9})$/.test(properties.MainPID)) throw failure('LINUX_STATUS_OBSERVATION_INVALID');
    const observation = {
      load: properties.LoadState,
      active: properties.ActiveState,
      sub: properties.SubState,
      fragment: properties.FragmentPath,
      pid: Number(properties.MainPID),
      unitFileState: properties.UnitFileState,
    };
    classifyBotObservation(observation);
    return observation;
  } catch {
    throw failure('LINUX_STATUS_OBSERVATION_INVALID');
  }
}

/** Independently observe only the fixed bot unit; never run a service action. */
export function observeBotUnit() {
  return new Promise((resolve, reject) => {
    let child;
    let timer;
    let settled = false;
    let bytes = 0;
    const chunks = [];
    const refuse = (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { child?.kill('SIGKILL'); } catch { /* The observation already failed closed. */ }
      reject(failure(code));
    };
    try {
      child = childProcess.spawn('/usr/bin/systemctl', [
        'show', UNIT, '--all', '--no-pager', `--property=${PROPERTIES.join(',')}`,
      ], {
        cwd: '/',
        env: { PATH: '/usr/bin:/bin', LANG: 'C', LC_ALL: 'C', SYSTEMD_COLORS: '0' },
        shell: false,
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch {
      refuse('LINUX_STATUS_OBSERVATION_FAILED');
      return;
    }
    child.on('error', () => refuse('LINUX_STATUS_OBSERVATION_FAILED'));
    child.stdout.on('error', () => refuse('LINUX_STATUS_OBSERVATION_FAILED'));
    child.stderr.on('error', () => refuse('LINUX_STATUS_OBSERVATION_FAILED'));
    timer = setTimeout(() => refuse('LINUX_STATUS_OBSERVATION_LIMIT'), OBSERVATION_TIMEOUT_MS);
    child.stdout.on('data', (chunk) => {
      if (settled) return;
      bytes += chunk.length;
      if (bytes > OBSERVATION_BYTES) {
        refuse('LINUX_STATUS_OBSERVATION_LIMIT');
        return;
      }
      chunks.push(chunk);
    });
    child.stderr.on('data', (chunk) => {
      if (chunk.length > 0) refuse('LINUX_STATUS_OBSERVATION_FAILED');
    });
    child.once('close', (code, signal) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      // Unlike status, show returns zero for an explicit not-found/inactive
      // unit. Nonzero exits (including 3/4) are never absence evidence.
      if (code !== 0 || signal !== null) {
        reject(failure('LINUX_STATUS_OBSERVATION_FAILED'));
        return;
      }
      try { resolve(parseObservation(Buffer.concat(chunks, bytes))); }
      catch { reject(failure('LINUX_STATUS_OBSERVATION_INVALID')); }
    });
  });
}

/** Check status bytes against independently observed runtime, not installation alone. */
export function verifyBotStatus(stdout, observation, expected, architecture) {
  if (!['absent', 'running', 'stopped'].includes(expected) || !['x64', 'arm64'].includes(architecture)) {
    throw failure('LINUX_STATUS_EXPECTATION_INVALID');
  }
  let envelope;
  try {
    if (typeof stdout !== 'string' && !(stdout instanceof Uint8Array)) throw failure('LINUX_STATUS_RECEIPT_INVALID');
    if ((typeof stdout === 'string' ? Buffer.byteLength(stdout, 'utf8') : stdout.byteLength) > REQUEST_LIMITS.maxBytes + 1) {
      throw failure('LINUX_STATUS_RECEIPT_INVALID');
    }
    const bytes = Buffer.from(stdout);
    if (bytes.length < 2 || bytes.at(-1) !== 0x0a ||
        (typeof stdout === 'string' && bytes.toString('utf8') !== stdout)) throw failure('LINUX_STATUS_RECEIPT_INVALID');
    envelope = parseStrictJsonBytes(bytes.subarray(0, -1), REQUEST_LIMITS);
    // serviceReceiptBytes validates the complete service envelope via
    // canonicalServiceReceipt, including the status fingerprint and zero writes.
    if (!serviceReceiptBytes(envelope).equals(bytes) || envelope.status !== 'ok' ||
        envelope.operation !== 'status' || envelope.writes !== 0) throw failure('LINUX_STATUS_RECEIPT_INVALID');
  } catch {
    throw failure('LINUX_STATUS_RECEIPT_INVALID');
  }
  const receipt = envelope.receipt;
  if (receipt.platform !== 'linux' || receipt.architecture !== architecture ||
      receipt.component !== 'bot' || receipt.serviceKey !== 'bot') throw failure('LINUX_STATUS_TARGET_MISMATCH');
  const snapshot = observationSnapshot(observation);
  const state = classifyBotObservation(snapshot);
  if (state !== expected || receipt.ownership !== (expected === 'absent' ? 'absent' : 'owned') ||
      receipt.service !== (expected === 'absent' ? 'missing' : expected) ||
      receipt.activation !== (expected === 'absent' ? 'disabled-not-startable' :
        snapshot.unitFileState === 'enabled' ? 'enabled' : 'suppressed-controller-startable')) {
    throw failure('LINUX_STATUS_MISMATCH');
  }
}
