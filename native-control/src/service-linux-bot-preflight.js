import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, readSync } from 'node:fs';
import { createServer } from 'node:net';
import { basename, dirname, join } from 'node:path/posix';
import { parseChannelMap, parseHostTokens } from '@gjc-remote/shared/bot-configuration.js';
import { managedHostSetFingerprint } from '@gjc-remote/shared/mapping-envelope';
import { INVOKE_OWNERSHIP_RETENTION_MS } from '@gjc-remote/shared/protocol';
import {
  serviceNativeIdentityFingerprint, validateServiceNativeIdentity,
} from '@gjc-remote/shared/service-lifecycle-envelope';
import { canonicalJson } from '@gjc-remote/shared/strict-json';
import { withFile } from './service-linux-install-host.js';

const ENVIRONMENT_FILE = '/etc/gjc-remote/bot.env';
const ENVIRONMENT_KEYS = new Set([
  'DISCORD_TOKEN', 'HOST_TOKENS', 'GJC_BOT_ALLOWED_USERS', 'GJC_REMOTE_REQUIRE_ALLOWLIST', 'HOST_WS_PORT',
  'GJC_INVOKE_IDLE_TIMEOUT_MS', 'GJC_INVOKE_HARD_CAP_MS', 'GJC_REMOTE_DEBUG', 'CHANNELS_CONFIG',
]);
// Above these values the bot ends at its start. It adds 10 seconds to the hard cap.
const TIMEOUT_MAXIMUM = Object.freeze({
  GJC_INVOKE_IDLE_TIMEOUT_MS: INVOKE_OWNERSHIP_RETENTION_MS, GJC_INVOKE_HARD_CAP_MS: INVOKE_OWNERSHIP_RETENTION_MS - 10_000,
});
const DEFAULT_PORT = 7711;
const MAX_HOSTS = 16;
const CHANNELS_BYTES = 1024 * 1024;

function need(condition) {
  if (!condition) throw new Error('refused');
}

// A receipt shows only the code. The cause can contain a value of a protected file,
// so nothing of it leaves this module.
function check(name, run) {
  try { return run(); } catch {
    throw Object.assign(new Error('Linux bot configuration refused'), {
      code: `SERVICE_BOT_CONFIG_${name}`, operation: 'check_bot_configuration', writes: 0, ambiguous: false,
    });
  }
}

/**
 * Accepts the part of the systemd EnvironmentFile syntax that has one meaning, and
 * only values with which the bot starts. The file wins over the unit's own values.
 */
export function checkLinuxBotEnvironment(bytes, configuration) {
  const fields = check('FORMAT', () => {
    const text = bytes.toString('latin1');
    need(!/[^\x20-\x7e\n]/.test(text));
    const values = new Map();
    for (const line of text.split('\n')) {
      if (line === '') continue;
      const match = /^([A-Z][A-Z0-9_]*)=(.*)$/.exec(line);
      need(match !== null && !values.has(match[1]) && !/["'\\#]|^ | $/.test(match[2]));
      values.set(match[1], match[2]);
    }
    return values;
  });
  const value = (name) => fields.get(name) ?? '';
  check('KEY', () => need([...fields.keys()].every((name) => ENVIRONMENT_KEYS.has(name)) &&
    ['', '0'].includes(value('GJC_REMOTE_DEBUG')) &&
    (!fields.has('CHANNELS_CONFIG') || value('CHANNELS_CONFIG') === configuration.channelsConfig)));
  check('DISCORD_TOKEN', () => need(value('DISCORD_TOKEN') !== ''));
  const hostIds = check('HOST_TOKENS', () => {
    const tokens = parseHostTokens(value('HOST_TOKENS'));
    need(tokens.size >= 1 && tokens.size <= MAX_HOSTS && tokens.size === configuration.expectedHostCount &&
      managedHostSetFingerprint(tokens) === configuration.expectedHostSetFingerprint);
    return new Set(tokens.keys());
  });
  check('ALLOWED_USERS', () => {
    const required = value('GJC_REMOTE_REQUIRE_ALLOWLIST');
    const users = value('GJC_BOT_ALLOWED_USERS');
    need(['', '0', '1'].includes(required) && (users === '' ? required !== '1'
      : users.split(',').every((user) => /^[0-9]+$/.test(user.trim()))));
  });
  // The bot ignores text that is no time and uses its default, which an operator would not notice.
  check('TIMEOUT', () => need(Object.entries(TIMEOUT_MAXIMUM).every(([name, maximum]) => value(name) === '' ||
    (/^[1-9][0-9]{0,8}$/.test(value(name)) && Number(value(name)) <= maximum))));
  const port = check('PORT', () => {
    const text = value('HOST_WS_PORT');
    if (text === '') return DEFAULT_PORT;
    need(/^[1-9][0-9]{3,4}$/.test(text) && Number(text) >= 1024 && Number(text) <= 65535);
    return Number(text);
  });
  return { hostIds, port };
}

const fileIdentity = (stat) => ['dev', 'ino', 'mode', 'size', 'uid', 'gid', 'mtimeNs', 'ctimeNs']
  .map((key) => String(stat[key])).join(':');

const HOST = Object.freeze({
  readRootFile: (path, modes, limit) => withFile(path, (mode) => modes.includes(mode), limit, (fd, size, stat) => {
    const bytes = Buffer.alloc(size);
    need(readSync(fd, bytes, 0, size, 0) === size);
    return { bytes, identity: fileIdentity(stat) };
  }),
  hashRootFile: (path, modes, limit) => withFile(path, (mode) => modes.includes(mode), limit, (fd, size, stat) => {
    const hash = createHash('sha256');
    const chunk = Buffer.allocUnsafe(1024 * 1024);
    for (let offset = 0; offset < size;) {
      const count = readSync(fd, chunk, 0, Math.min(chunk.length, size - offset), offset);
      need(count > 0);
      hash.update(chunk.subarray(0, count));
      offset += count;
    }
    return { sha256: hash.digest('hex'), identity: fileIdentity(stat) };
  }),
  lstat: (path) => lstatSync(path, { bigint: true }),
  // On all addresses, as the bot listens.
  portIsFree: (port) => new Promise((resolve) => {
    const server = createServer();
    server.once('error', () => resolve(false));
    server.listen(port, () => server.close(() => resolve(true)));
  }),
  // The accounts that listen on the port, from the socket tables of the kernel.
  portListeners: (port) => ['/proc/net/tcp', '/proc/net/tcp6'].flatMap((path) => {
    let text;
    try { text = readFileSync(path, 'latin1'); } catch (error) {
      if (error?.code === 'ENOENT') return []; // A host without IPv6.
      throw error;
    }
    return text.split('\n').slice(1).map((line) => line.trim().split(/\s+/))
      .filter((fields) => fields[3] === '0A' && Number.parseInt(fields[1].split(':')[1], 16) === port)
      .map((fields) => fields[7]);
  }),
});

function readAccount(host, role) {
  const { bytes } = host.readRootFile('/etc/passwd', [0o644n], 1024 * 1024);
  const entries = bytes.toString('utf8').split('\n').map((line) => line.split(':')).filter(([name]) => name === 'gjc-bot');
  need(entries.length === 1 && `uid:${entries[0][2]}` === role.value && /^(?:0|[1-9][0-9]*)$/.test(entries[0][3]));
  return { uid: entries[0][2], gid: entries[0][3] };
}

// Only root can change the path, and the bot can pass every directory of it.
function checkDirectory(host, path, account) {
  for (let current = path; ; current = dirname(current)) {
    const directory = host.lstat(current);
    const pass = directory.gid === BigInt(account.gid) ? 0o010n : 0o001n;
    need(directory.isDirectory() && directory.uid === 0n && (directory.mode & 0o022n) === 0n && (directory.mode & pass) !== 0n);
    if (current === '/') return;
  }
}

function missing(host, path) {
  try { host.lstat(path); } catch (error) { return error?.code === 'ENOENT'; }
  return false;
}

// The native reader proves the owner and the exact ACL of the directory and the file.
function readChannels(native, roles, path, hostIds) {
  const identity = (value, profile) => {
    validateServiceNativeIdentity(value, 'linux', profile);
    need([roles.management.value, roles.system.value].includes(value.owner));
    return serviceNativeIdentityFingerprint(value, 'linux', profile);
  };
  const name = basename(path);
  const root = native.open_service_external_root(dirname(path), 'config');
  try {
    need(root.rootIdentity !== null);
    const directory = identity(root.rootIdentity, 'service-bot-config-directory');
    // Any of these makes the bot use the managed authority, which is not supported here.
    for (const trace of ['.gjc-remote-control', `.${name}.managed-history.json`, `.${name}.genesis-bootstrap-blocker`]) {
      need(native.read_service_external_object(root.handle, trace, 'facts', 0).kind === 'absent');
    }
    const file = native.read_service_external_object(root.handle, name, 'bytes', CHANNELS_BYTES);
    need(file.kind === 'file');
    const bytes = Buffer.from(file.bytes);
    const routes = Object.values(parseChannelMap(JSON.parse(bytes.toString('utf8'))));
    need(routes.every((route) => hostIds.has(route.hostId)));
    return { directory, file: identity(file.identity, 'service-bot-config-file'),
      sha256: createHash('sha256').update(bytes).digest('hex') };
  } finally { native.close_service_handle(root.handle); }
}

function createPreflight(runtimeSha256, host) {
  if (typeof runtimeSha256 !== 'string' || !/^[0-9a-f]{64}$/.test(runtimeSha256)) {
    throw new TypeError('the bot preflight needs the SHA-256 of the runtime');
  }
  const inspect = ({ native, request: { roles, configuration } }) => {
    const environment = check('FILE', () => host.readRootFile(ENVIRONMENT_FILE, [0o600n], 64 * 1024));
    let parsed;
    try { parsed = checkLinuxBotEnvironment(environment.bytes, configuration); } finally { environment.bytes.fill(0); }
    const account = check('ACCOUNT', () => readAccount(host, roles.bot));
    // Compared by content and never executed here.
    const runtime = check('RUNTIME', () => {
      checkDirectory(host, dirname(configuration.runtimePath), account);
      const image = host.hashRootFile(configuration.runtimePath, [0o555n, 0o755n], 512 * 1024 * 1024);
      need(image.sha256 === runtimeSha256);
      return image;
    });
    check('WORKING_DIRECTORY', () => {
      checkDirectory(host, configuration.workingDirectory, account);
      need(missing(host, join(configuration.workingDirectory, '.env')));
    });
    check('HOME', () => need(host.lstat(configuration.homeDirectory).isDirectory()));
    const channels = check('CHANNELS', () => readChannels(native, roles, configuration.channelsConfig, parsed.hostIds));
    return { port: parsed.port, uid: account.uid, snapshot: canonicalJson({ account, channels, environment: environment.identity, runtime }) };
  };
  return async ({ running = false, ...input }) => {
    const { port, uid, snapshot } = inspect(input);
    const free = await host.portIsFree(port);
    check('PORT_IN_USE', () => {
      if (free) return;
      // The bot that is going to be replaced still holds its port. Nobody else may.
      const listeners = running ? host.portListeners(port) : [];
      need(listeners.length > 0 && listeners.every((listener) => listener === uid));
    });
    // Synchronous, because it also runs directly before the start command.
    return () => {
      const current = inspect(input);
      check('CHANGED', () => need(current.snapshot === snapshot));
    };
  };
}

/**
 * Checks the configuration that would end the bot or keep it from becoming ready, before
 * the first write of an install. Returns the same check, which the host repeats before the
 * journal starts and directly before the start command. It also refuses a file that was
 * replaced in between.
 */
export function createLinuxBotPreflight({ runtimeSha256 }) {
  return createPreflight(runtimeSha256, HOST);
}

/** @internal The same checks over a controlled file system and port. */
export function createLinuxBotPreflightForTest({ runtimeSha256, host }) {
  return createPreflight(runtimeSha256, host);
}
