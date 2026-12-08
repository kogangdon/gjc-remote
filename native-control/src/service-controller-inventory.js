import { lstat } from 'node:fs/promises';
import { canonicalJson, parseCanonicalJsonBytes, assertStrictText, utf8Compare } from '@gjc-remote/shared/strict-json';

export const CONTROLLER_INVENTORY_LIMITS = Object.freeze({
  maxBytes: 4 * 1024 * 1024,
  maxDepth: 12,
  maxNodes: 100_000,
  moduleBytes: 24 * 1024 * 1024 + 256,
  objects: 512,
  loadEdges: 4096,
  profileRequirements: 64,
  pathBytes: 512,
  specifierBytes: 512,
  objectBytes: 128 * 1024 * 1024,
  totalObjectBytes: 512 * 1024 * 1024,
});

const generatedModule = new URL('./service-controller-private-inventory.generated.js', import.meta.url);
const commitmentPath = 'native-control/src/service-controller-private-inventory.generated.js';
const generatedAlias = /(?:^|\/)node_modules\/@gjc-remote\/native-control\/src\/service-controller-private-inventory\.generated\.js$/;
const objectKinds = new Set(['javascript', 'package-metadata', 'native-addon', 'elf']);
const mechanisms = new Set(['import', 'require', 'dlopen', 'exec', 'interpreter', 'dependency']);
const identifier = /^[a-z][a-z0-9._-]{0,63}$/;
const plain = (value) => value !== null && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype;
const exact = (value, keys) => plain(value) && Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
const sorted = (values, compare = utf8Compare) => values.every((value, index) => index === 0 || compare(values[index - 1], value) < 0);
const edgeKeys = ['from', 'to', 'mechanism', 'specifier'];

function refuse(reason) {
  const error = new Error(`SERVICE_STATUS_CONTROLLER_INVENTORY_${reason}`);
  error.code = error.message;
  error.operation = 'controller_code_inventory';
  throw error;
}

export function compareControllerLoadEdges(left, right) {
  for (const key of edgeKeys) {
    const order = utf8Compare(left[key], right[key]);
    if (order !== 0) return order;
  }
  return 0;
}

function logicalId(value) {
  return typeof value === 'string' && identifier.test(value);
}

function relativePath(value) {
  if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value) > CONTROLLER_INVENTORY_LIMITS.pathBytes ||
      /[\\:]/.test(value)) return false;
  assertStrictText(value);
  const parts = value.split('/');
  return parts.length <= 16 && parts.every((part) => part !== '' && part !== '.' && part !== '..' && Buffer.byteLength(part) <= 255);
}

function boundedArray(value, minimum, maximum) {
  return Array.isArray(value) && value.length >= minimum && value.length <= maximum;
}

// Syntactic/reference closure only: neither graph completeness, native-purpose
// provenance, profile evidence nor pre-load authentication follows from this API.
export function validateControllerInventory(inventory, target) {
  try {
    const limits = CONTROLLER_INVENTORY_LIMITS;
    const text = canonicalJson(inventory, limits);
    if (Buffer.byteLength(text) > limits.maxBytes ||
        !exact(inventory, ['schemaVersion', 'kind', 'purpose', 'target', 'controllerRelease', 'objects', 'actors', 'bridge', 'loadEdges', 'nativeAddon', 'profileRequirements']) ||
        inventory.schemaVersion !== 2 || inventory.kind !== 'gjc-remote-controller-private-code-inventory' ||
        inventory.purpose !== 'linux-status-controller-private' ||
        !exact(inventory.target, ['platform', 'architecture']) || inventory.target.platform !== 'linux' ||
        !['x64', 'arm64'].includes(inventory.target.architecture) ||
        !exact(inventory.controllerRelease, ['sourceCommit']) || typeof inventory.controllerRelease.sourceCommit !== 'string' ||
        !/^[0-9a-f]{40}$/.test(inventory.controllerRelease.sourceCommit) ||
        !boundedArray(inventory.objects, 8, limits.objects) || !boundedArray(inventory.loadEdges, 2, limits.loadEdges) ||
        !exact(inventory.actors, ['bootstrap', 'worker', 'host', 'command']) ||
        !exact(inventory.nativeAddon, ['addon', 'manifest', 'signature']) ||
        !boundedArray(inventory.profileRequirements, 1, limits.profileRequirements) ||
        !inventory.profileRequirements.every(logicalId) || !sorted(inventory.profileRequirements)) refuse('INVALID');
    const objects = new Map();
    const paths = new Set();
    let total = 0;
    for (const object of inventory.objects) {
      if (!exact(object, ['id', 'root', 'path', 'byteLength', 'sha256', 'kind']) || !logicalId(object.id) ||
          !['controller', 'system'].includes(object.root) || !relativePath(object.path) ||
          (object.root === 'controller' && (object.path === commitmentPath || generatedAlias.test(object.path))) ||
          paths.has(`${object.root}:${object.path}`) || objects.has(object.id) ||
          !Number.isSafeInteger(object.byteLength) || object.byteLength < 1 || object.byteLength > limits.objectBytes ||
          typeof object.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(object.sha256) || !objectKinds.has(object.kind)) refuse('INVALID');
      total += object.byteLength;
      if (total > limits.totalObjectBytes) refuse('INVALID');
      objects.set(object.id, object);
      paths.add(`${object.root}:${object.path}`);
    }
    if (!sorted(inventory.objects.map((object) => object.id))) refuse('INVALID');
    if (new Set(Object.values(inventory.actors)).size !== 4) refuse('INVALID');
    for (const [role, id] of Object.entries(inventory.actors)) {
      const kinds = role === 'bootstrap' ? ['javascript', 'elf']
        : role === 'worker' ? ['javascript'] : ['elf'];
      if (!logicalId(id) || !objects.has(id) ||
          !kinds.includes(objects.get(id).kind)) refuse('INVALID');
      const object = objects.get(id);
      if (object.root !== (role === 'command' ? 'system' : 'controller') ||
          (role === 'command' && object.path !== 'usr/bin/systemctl')) refuse('INVALID');
    }
    const native = inventory.nativeAddon;
    if (!logicalId(inventory.bridge) || !objects.has(inventory.bridge) ||
        objects.get(inventory.bridge).kind !== 'native-addon' || objects.get(inventory.bridge).root !== 'controller' ||
        inventory.bridge === native.addon) refuse('INVALID');
    if (new Set(Object.values(native)).size !== 3) refuse('INVALID');
    for (const [role, id] of Object.entries(native)) {
      if (!logicalId(id) || !objects.has(id) || objects.get(id).root !== 'controller' ||
          objects.get(id).kind !== (role === 'addon' ? 'native-addon' : 'package-metadata')) refuse('INVALID');
    }
    const adjacency = new Map();
    for (const edge of inventory.loadEdges) {
      if (!exact(edge, edgeKeys) || !logicalId(edge.from) || !logicalId(edge.to) ||
          !objects.has(edge.from) || !objects.has(edge.to) || !mechanisms.has(edge.mechanism) ||
          typeof edge.specifier !== 'string' || edge.specifier.length === 0 || Buffer.byteLength(edge.specifier) > limits.specifierBytes) refuse('INVALID');
      assertStrictText(edge.specifier);
      const source = objects.get(edge.from).kind;
      const destination = objects.get(edge.to).kind;
      const targets = {
        import: ['javascript', 'package-metadata'],
        require: ['javascript', 'package-metadata', 'native-addon'],
        dlopen: ['native-addon', 'elf'],
        exec: ['elf', 'javascript'],
        interpreter: ['elf'],
        dependency: ['elf'],
      };
      if (source === 'package-metadata' || !targets[edge.mechanism].includes(destination)) refuse('INVALID');
      if (!adjacency.has(edge.from)) adjacency.set(edge.from, []);
      adjacency.get(edge.from).push(edge.to);
    }
    if (!sorted(inventory.loadEdges, compareControllerLoadEdges)) refuse('INVALID');
    const visited = new Set();
    const pending = Object.values(inventory.actors);
    // Cycles are legitimate. Each vertex is expanded once; no recursive walk.
    while (pending.length > 0) {
      const id = pending.pop();
      if (visited.has(id)) continue;
      visited.add(id);
      pending.push(...(adjacency.get(id) ?? []));
    }
    if (inventory.objects.some((object) => object.kind !== 'package-metadata' && !visited.has(object.id))) refuse('INVALID');
  } catch {
    refuse('INVALID');
  }
  if (target !== undefined && (!exact(target, ['platform', 'architecture']) ||
      target.platform !== inventory.target.platform || target.architecture !== inventory.target.architecture)) refuse('TARGET_MISMATCH');
  return inventory;
}

export function parseControllerInventory(bytes, target) {
  let inventory;
  try {
    inventory = parseCanonicalJsonBytes(bytes, CONTROLLER_INVENTORY_LIMITS);
  } catch {
    refuse('INVALID');
  }
  return validateControllerInventory(inventory, target);
}

function freezeInventory(value) {
  if (value !== null && typeof value === 'object') {
    for (const child of Object.values(value)) freezeInventory(child);
    Object.freeze(value);
  }
  return value;
}

// PRECONDITION: the initial trusted deployment boundary has authenticated and
// lifetime-protected this module AND the generated module before this import.
// Importing executable JS cannot establish that boundary. No authority brand,
// native signature verification or actual launch qualification is produced here.
export async function loadInstalledControllerInventory() {
  if (arguments.length !== 0) refuse('INVALID');
  try {
    const stat = await lstat(generatedModule);
    if (!stat.isFile() || stat.size > CONTROLLER_INVENTORY_LIMITS.moduleBytes) refuse('INVALID');
  } catch (error) {
    if (error.code === 'ENOENT') refuse('UNAVAILABLE');
    refuse('INVALID');
  }
  let module;
  try {
    module = await import(generatedModule.href);
  } catch {
    refuse('INVALID');
  }
  if (Object.keys(module).length !== 1 || typeof module.controllerInventoryText !== 'string') refuse('INVALID');
  return freezeInventory(parseControllerInventory(Buffer.from(module.controllerInventoryText, 'utf8'), {
    platform: process.platform,
    architecture: process.arch,
  }));
}
