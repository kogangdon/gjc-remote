// Prepare one new private management copy from an independently pinned source
// tree and one externally pinned canonical delegation. This does not modify a
// source copy, create service evidence, or call the Linux execution host.
import { constants, chmodSync, closeSync, cpSync, fsyncSync, lstatSync, openSync, readFileSync, realpathSync, unlinkSync, writeSync } from 'node:fs';
import { dirname, join, posix as posixPath, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalJsonBytes, parseCanonicalJsonBytes } from '../shared/strict-json.js';
import {
  readLinuxSuccessorProtectedFileInternal,
  validateLinuxSuccessorDelegationBytesInternal,
} from '../native-control/src/service-linux-successor-delegation.js';
import { firstInstallCopySha256 } from './linux-first-install-copy.mjs';

const PREPARATION_FILE = '/etc/gjc-remote/successor-management-preparation.json';
// Protected preparation JSON pins a pristine source tree, fresh output path,
// delegation path/hash and root-only consumption directory. The reviewed copy
// must provide native-control/src/management-options.mjs with the synchronous
// frozen { hostOptions, invocation } contract; hostOptions are passed unchanged
// to createLinuxSuccessorExecutionHost(options). `reviewedCopySha256` is the
// pre-slot tree hash (the only modified file is the originally null slot); the
// finished tree hash is returned separately to avoid a circular self-pin.
const LIMITS = Object.freeze({ maxBytes: 256 * 1024, maxDepth: 32, maxNodes: 100_000 });
const HASH = /^[0-9a-f]{64}$/;
const MACHINE = /^[0-9a-f]{32}$/;
const BOOT = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const PREPARATION_KEYS = Object.freeze(['schemaVersion', 'kind', 'reviewedCopyPath', 'reviewedCopySha256',
  'outputCopyPath', 'delegationPath', 'delegationSha256', 'consumptionDirectory']);
const DELEGATION_KEYS = Object.freeze(['schemaVersion', 'kind', 'operation', 'request', 'anchorFingerprint', 'bootId',
  'machineId', 'transactionId', 'transactionNonce', 'managementCopySha256', 'stopPoint']);
const SLOT_RELATIVE = 'native-control/src/service-linux-successor-installation.js';
const HOST_RELATIVE = 'native-control/src/service-linux-successor-host.js';
const ADAPTER_RELATIVE = 'native-control/src/service-linux-successor-adapter.js';
const DELEGATION_RELATIVE = 'native-control/src/service-linux-successor-delegation.js';
const MANAGEMENT_OPTIONS_RELATIVE = 'native-control/src/management-options.mjs';
const PREPARATION_KIND = 'linux-successor-management-preparation-v1';

function refuse(message = 'LINUX_SUCCESSOR_MANAGEMENT_PREPARATION_REFUSED') {
  throw new Error(message);
}

function plain(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.getPrototypeOf(value) === Object.prototype;
}

function exact(value, keys) {
  if (!plain(value) || Reflect.ownKeys(value).length !== keys.length) refuse();
  const result = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) refuse();
    result[key] = descriptor.value;
  }
  return result;
}

function absolutePath(value) {
  return typeof value === 'string' && posixPath.isAbsolute(value) && posixPath.resolve(value) === value &&
    !/[\x00-\x1f\x7f]/.test(value);
}

function hash(value) {
  return typeof value === 'string' && HASH.test(value);
}

function parseCanonical(bytes) {
  let parsed;
  try {
    parsed = parseCanonicalJsonBytes(bytes, LIMITS);
  } catch {
    refuse();
  }
  if (!canonicalJsonBytes(parsed, LIMITS).equals(bytes)) refuse();
  return parsed;
}

function currentIdentity() {
  if (process.platform !== 'linux' || process.arch !== 'x64' || typeof process.getuid !== 'function' ||
      process.getuid() !== 0 || process.geteuid() !== 0 || process.getgid() !== 0 || process.getegid() !== 0 ||
      process.getgroups().some((gid) => gid !== 0)) refuse('LINUX_SUCCESSOR_MANAGEMENT_PRECONDITION');
  const machine = readFileSync('/etc/machine-id', 'ascii');
  const boot = readFileSync('/proc/sys/kernel/random/boot_id', 'ascii');
  if (!/^[0-9a-f]{32}\n?$/.test(machine) || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\n?$/.test(boot)) refuse();
  return Object.freeze({ machineId: machine.trim(), bootId: boot.trim() });
}

function validatePreparation(value) {
  const config = exact(value, PREPARATION_KEYS);
  if (config.schemaVersion !== 1 || config.kind !== PREPARATION_KIND ||
      !absolutePath(config.reviewedCopyPath) || !absolutePath(config.outputCopyPath) ||
      !absolutePath(config.delegationPath) || !absolutePath(config.consumptionDirectory) ||
      !hash(config.reviewedCopySha256) || !hash(config.delegationSha256) ||
      config.reviewedCopyPath === config.outputCopyPath ||
      config.outputCopyPath.startsWith(`${config.reviewedCopyPath}/`) ||
      config.reviewedCopyPath.startsWith(`${config.outputCopyPath}/`)) refuse();
  return config;
}

function recordFromDelegation(delegation) {
  return Object.fromEntries(DELEGATION_KEYS.map((key) => [key, delegation[key]]));
}

/** Validate the externally pinned preparation inputs without performing writes. */
export function validateLinuxSuccessorManagementPreparationInternal(input) {
  const fields = exact(input, ['preparationBytes', 'delegationBytes', 'machineId', 'bootId']);
  if (!Buffer.isBuffer(fields.preparationBytes) || !Buffer.isBuffer(fields.delegationBytes) ||
      typeof fields.machineId !== 'string' || !MACHINE.test(fields.machineId) ||
      typeof fields.bootId !== 'string' || !BOOT.test(fields.bootId)) refuse();
  const config = validatePreparation(parseCanonical(fields.preparationBytes));
  const delegation = validateLinuxSuccessorDelegationBytesInternal({ bytes: fields.delegationBytes,
    delegationSha256: config.delegationSha256, managementCopySha256: config.reviewedCopySha256,
    machineId: fields.machineId, bootId: fields.bootId });
  return Object.freeze({ config: Object.freeze(config), delegation: recordFromDelegation(delegation),
    operation: delegation.operation, requestSha256: delegation.requestSha256 });
}

function renderSource({ config, delegation, operation, requestSha256 }) {
  const encodedDelegation = canonicalJsonBytes(delegation, LIMITS).toString('utf8');
  const encodedPins = canonicalJsonBytes({ operation, requestSha256, delegationSha256: config.delegationSha256,
    delegationPath: config.delegationPath, consumptionDirectory: config.consumptionDirectory }, LIMITS).toString('utf8');
  return `// Generated only in a new, independently reviewed Linux successor management copy.\n` +
`import { createLinuxSuccessorInstallationSelectorInternal } from './service-linux-successor-adapter.js';\n` +
`import { createLinuxSuccessorDelegationConsumerInternal } from './service-linux-successor-delegation.js';\n` +
`import { createLinuxSuccessorExecutionHost } from './service-linux-successor-host.js';\n` +
`import { createManagementOptions } from './management-options.mjs';\n\n` +
`import { types } from 'node:util';\n\n` +
`const pins = Object.freeze(${encodedPins});\n` +
`const delegation = Object.freeze(${encodedDelegation});\n` +
`function exact(value, keys) {\n` +
`  if (value === null || typeof value !== 'object' || Array.isArray(value) || types.isProxy(value) ||\n` +
`      Object.getPrototypeOf(value) !== Object.prototype ||\n` +
`      !Object.isFrozen(value) || Reflect.ownKeys(value).length !== keys.length) return null;\n` +
`  const copy = {};\n` +
`  for (const key of keys) {\n` +
`    const field = Object.getOwnPropertyDescriptor(value, key);\n` +
`    if (!field?.enumerable || !Object.hasOwn(field, 'value')) return null;\n` +
`    copy[key] = field.value;\n` +
`  }\n` +
`  return copy;\n` +
`}\n` +
`function frozenTree(value, seen = new WeakSet()) {\n` +
`  if (value === null || typeof value !== 'object') return true;\n` +
`  if (types.isProxy(value)) return false;\n` +
`  if (seen.has(value)) return true;\n` +
`  seen.add(value);\n` +
`  return Object.isFrozen(value) && Reflect.ownKeys(value).every((key) => {\n` +
`    const field = Object.getOwnPropertyDescriptor(value, key);\n` +
`    return field && Object.hasOwn(field, 'value') && frozenTree(field.value, seen);\n` +
`  });\n` +
`}\n` +
`const consumer = createLinuxSuccessorDelegationConsumerInternal({ delegationPath: pins.delegationPath,\n` +
`  consumptionDirectory: pins.consumptionDirectory, delegationSha256: pins.delegationSha256, delegation });\n` +
`function select() {\n` +
`  if (arguments.length !== 0) return null;\n` +
`  if (typeof createManagementOptions !== 'function' || types.isProxy(createManagementOptions) ||\n` +
`      types.isAsyncFunction(createManagementOptions) || types.isGeneratorFunction(createManagementOptions) ||\n` +
`      !Object.isFrozen(createManagementOptions)) throw new TypeError('invalid reviewed Linux successor management API');\n` +
`  const provided = createManagementOptions(Object.freeze({ operation: pins.operation, delegation: consumer }));\n` +
`  const fields = exact(provided, ['hostOptions', 'invocation']);\n` +
`  if (fields === null || !frozenTree(fields.hostOptions) || !frozenTree(fields.invocation) ||\n` +
`      fields.hostOptions.operation !== pins.operation) throw new TypeError('invalid reviewed Linux successor management options');\n` +
`  const executionHost = createLinuxSuccessorExecutionHost(fields.hostOptions);\n` +
`  return createLinuxSuccessorInstallationSelectorInternal({ authorizationConsumer: consumer, executionHost,\n` +
`    invocation: fields.invocation })();\n` +
`}\n` +
`export const linuxSuccessorInstallation = Object.freeze(select);\n`;
}

/** Build deterministic slot text for the independently validated pins. */
export function renderLinuxSuccessorManagementInstallationInternal(input) {
  const fields = exact(input, ['config', 'delegation', 'operation', 'requestSha256']);
  const config = validatePreparation(fields.config);
  const delegation = exact(fields.delegation, DELEGATION_KEYS);
  if (!['update', 'rollback', 'uninstall', 'recover'].includes(fields.operation) || !hash(fields.requestSha256)) refuse();
  const delegationBytes = canonicalJsonBytes(delegation, LIMITS);
  const validated = validateLinuxSuccessorDelegationBytesInternal({ bytes: delegationBytes,
    delegationSha256: config.delegationSha256, managementCopySha256: config.reviewedCopySha256,
    machineId: delegation.machineId, bootId: delegation.bootId });
  if (validated.operation !== fields.operation || validated.requestSha256 !== fields.requestSha256) refuse();
  return renderSource({ config, delegation, operation: fields.operation, requestSha256: fields.requestSha256 });
}

function requireCopyRoot(path) {
  if (!absolutePath(path) || realpathSync(path) !== path) refuse('LINUX_SUCCESSOR_MANAGEMENT_PRECONDITION');
  const stat = lstatSync(path, { bigint: true });
  if (!stat.isDirectory() || stat.uid !== 0n || (stat.mode & 0o7777n) !== 0o700n) {
    refuse('LINUX_SUCCESSOR_MANAGEMENT_PRECONDITION');
  }
}

function requireOutputParent(path) {
  const parent = dirname(path);
  if (realpathSync(parent) !== parent) refuse('LINUX_SUCCESSOR_MANAGEMENT_PRECONDITION');
  const stat = lstatSync(parent, { bigint: true });
  if (!stat.isDirectory() || stat.uid !== 0n || (stat.mode & 0o7777n) !== 0o700n) {
    refuse('LINUX_SUCCESSOR_MANAGEMENT_PRECONDITION');
  }
  try {
    lstatSync(path, { bigint: true });
    refuse('LINUX_SUCCESSOR_MANAGEMENT_OUTPUT_EXISTS');
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error;
  }
}

function requireConsumptionDirectory(path) {
  if (!absolutePath(path) || realpathSync(path) !== path) refuse('LINUX_SUCCESSOR_MANAGEMENT_PRECONDITION');
  const stat = lstatSync(path, { bigint: true });
  if (!stat.isDirectory() || stat.uid !== 0n || (stat.mode & 0o7777n) !== 0o700n) {
    refuse('LINUX_SUCCESSOR_MANAGEMENT_PRECONDITION');
  }
}

function exactNullSlot(path) {
  const stat = lstatSync(path, { bigint: true });
  if (!stat.isFile() || stat.uid !== 0n || stat.nlink !== 1n || (stat.mode & 0o7022n) !== 0n) refuse();
  const source = readFileSync(path, 'utf8');
  if (!/^\/\/ Independent, inert package-composition slot[\s\S]*export const linuxSuccessorInstallation = null;\n$/.test(source)) {
    refuse('LINUX_SUCCESSOR_MANAGEMENT_SOURCE_SLOT_MISMATCH');
  }
}

function createSlotFile(path, content) {
  unlinkSync(path);
  const descriptor = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o444);
  try {
    const bytes = Buffer.from(content, 'utf8');
    let offset = 0;
    while (offset < bytes.length) {
      const count = writeSync(descriptor, bytes, offset, bytes.length - offset, offset);
      if (count <= 0) refuse();
      offset += count;
    }
    fsyncSync(descriptor);
  } finally {
    closeSync(descriptor);
  }
  chmodSync(path, 0o444);
  const directory = openSync(dirname(path), constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try {
    fsyncSync(directory);
  } finally {
    closeSync(directory);
  }
}

async function prepare(config, delegationBytes, identity) {
  const pins = validateLinuxSuccessorManagementPreparationInternal({ preparationBytes: canonicalJsonBytes(config, LIMITS),
    delegationBytes, machineId: identity.machineId, bootId: identity.bootId });
  config = pins.config;
  const sourceHash = await firstInstallCopySha256(config.reviewedCopyPath);
  if (sourceHash !== config.reviewedCopySha256) refuse('LINUX_SUCCESSOR_MANAGEMENT_SOURCE_HASH_MISMATCH');
  requireCopyRoot(config.reviewedCopyPath);
  requireOutputParent(config.outputCopyPath);
  requireConsumptionDirectory(config.consumptionDirectory);
  for (const relative of [SLOT_RELATIVE, HOST_RELATIVE, ADAPTER_RELATIVE, DELEGATION_RELATIVE, MANAGEMENT_OPTIONS_RELATIVE]) {
    const path = join(config.reviewedCopyPath, relative);
    if (!lstatSync(path, { bigint: true }).isFile()) refuse('LINUX_SUCCESSOR_MANAGEMENT_SOURCE_INCOMPLETE');
  }
  exactNullSlot(join(config.reviewedCopyPath, SLOT_RELATIVE));
  const hostSource = readFileSync(join(config.reviewedCopyPath, HOST_RELATIVE), 'utf8');
  const adapterSource = readFileSync(join(config.reviewedCopyPath, ADAPTER_RELATIVE), 'utf8');
  const managementOptionsSource = readFileSync(join(config.reviewedCopyPath, MANAGEMENT_OPTIONS_RELATIVE), 'utf8');
  if (!hostSource.includes('export function createLinuxSuccessorExecutionHost(') ||
      !adapterSource.includes('export function createLinuxSuccessorInstallationSelectorInternal(') ||
      !managementOptionsSource.includes('export function createManagementOptions(') ||
      /\bprocess\.(?:env|argv)\b/.test(managementOptionsSource)) {
    refuse('LINUX_SUCCESSOR_MANAGEMENT_SOURCE_API_MISMATCH');
  }

  cpSync(config.reviewedCopyPath, config.outputCopyPath, { recursive: true, verbatimSymlinks: true,
    force: false, errorOnExist: true });
  chmodSync(config.outputCopyPath, 0o700);
  if (await firstInstallCopySha256(config.reviewedCopyPath) !== sourceHash ||
      await firstInstallCopySha256(config.outputCopyPath) !== sourceHash) {
    refuse('LINUX_SUCCESSOR_MANAGEMENT_COPY_CHANGED_DURING_PREPARATION');
  }
  const outputSlot = join(config.outputCopyPath, SLOT_RELATIVE);
  exactNullSlot(outputSlot);
  const source = renderSource({ config, delegation: pins.delegation, operation: pins.operation,
    requestSha256: pins.requestSha256 });
  createSlotFile(outputSlot, source);
  const preparedCopySha256 = await firstInstallCopySha256(config.outputCopyPath);
  return Object.freeze({ schemaVersion: 1, kind: 'linux-successor-management-prepared-v1', status: 'prepared',
    operation: pins.operation, reviewedCopySha256: config.reviewedCopySha256,
    delegationSha256: config.delegationSha256, preparedCopySha256, serviceControlWrites: 0,
    slotPath: join(config.outputCopyPath, SLOT_RELATIVE), managementOptionsPath: join(config.outputCopyPath, MANAGEMENT_OPTIONS_RELATIVE) });
}

export async function runLinuxSuccessorManagementPreparation() {
  const identity = currentIdentity();
  const preparationBytes = readLinuxSuccessorProtectedFileInternal(PREPARATION_FILE);
  const config = validatePreparation(parseCanonical(preparationBytes));
  const delegationBytes = readLinuxSuccessorProtectedFileInternal(config.delegationPath);
  const result = await prepare(config, delegationBytes, identity);
  return canonicalJsonBytes(result, LIMITS);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    if (process.argv.length !== 2) refuse('LINUX_SUCCESSOR_MANAGEMENT_USAGE');
    const output = await runLinuxSuccessorManagementPreparation();
    process.stdout.write(output);
    process.stdout.write('\n');
  } catch (error) {
    const code = error?.message === 'LINUX_SUCCESSOR_MANAGEMENT_USAGE'
      ? 'LINUX_SUCCESSOR_MANAGEMENT_USAGE' : 'LINUX_SUCCESSOR_MANAGEMENT_PREPARATION_REFUSED';
    process.stderr.write(`${JSON.stringify({ schemaVersion: 1, kind: 'linux-successor-management-refusal', code, serviceControlWrites: 0 })}\n`);
    process.exitCode = code === 'LINUX_SUCCESSOR_MANAGEMENT_USAGE' ? 64 : 2;
  }
}
