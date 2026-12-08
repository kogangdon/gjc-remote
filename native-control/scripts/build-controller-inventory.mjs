import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open, readlink, unlink } from 'node:fs/promises';
import { basename, dirname, isAbsolute, join, parse, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { types } from 'node:util';
import { canonicalJson, parseCanonicalJsonBytes, parseStrictJsonBytes } from '@gjc-remote/shared/strict-json';
import {
  CONTROLLER_INVENTORY_LIMITS,
  parseControllerInventory,
  validateControllerInventory,
} from '../src/service-controller-inventory.js';

const outputRelativePath = 'native-control/src/service-controller-private-inventory.generated.js';
const specificationRelativePath = 'native-control/src/service-status-code-specification.json';
const edgeKeys = ['from', 'to', 'mechanism', 'specifier'];
const packageJsonLimits = Object.freeze({ maxBytes: 65536, maxDepth: 12, maxNodes: 10000 });
const typedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype);
const typedBuffer = Object.getOwnPropertyDescriptor(typedArrayPrototype, 'buffer').get;
const typedOffset = Object.getOwnPropertyDescriptor(typedArrayPrototype, 'byteOffset').get;
const typedLength = Object.getOwnPropertyDescriptor(typedArrayPrototype, 'byteLength').get;
const resizableBuffer = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, 'resizable')?.get;
const exact = (value, keys) => value !== null && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype &&
  Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));

function failure(reason) {
  const error = new Error(`SERVICE_STATUS_CONTROLLER_INVENTORY_${reason}`);
  error.code = error.message;
  return error;
}

function refuse(reason) {
  throw failure(reason);
}

function ownData(value, key) {
  try { return Object.getOwnPropertyDescriptor(value, key)?.value; } catch { return undefined; }
}

function boundedFailure(error, fallback) {
  const code = ownData(error, 'code');
  const prefix = 'SERVICE_STATUS_CONTROLLER_INVENTORY_';
  const reason = typeof code === 'string' && /^SERVICE_STATUS_CONTROLLER_INVENTORY_[A-Z_]+$/.test(code) &&
    ownData(error, 'message') === code ? code.slice(prefix.length) : fallback;
  // Tooling preserves the first bounded code, not a caught exception's identity.
  // Never mutate frozen errors or invoke accessor metadata while adding cleanup evidence.
  const primary = failure(reason);
  if (ownData(error, 'cleanupUncertain') === true) primary.cleanupUncertain = true;
  return primary;
}

function requireNofollow() {
  if (process.platform === 'win32' || !Number.isInteger(constants.O_NOFOLLOW) || !Number.isInteger(constants.O_NONBLOCK)) refuse('NOFOLLOW_UNSUPPORTED');
}

function same(left, right) {
  return left.dev === right.dev && left.ino === right.ino && left.size === right.size &&
    left.mtimeNs === right.mtimeNs && left.ctimeNs === right.ctimeNs &&
    left.mode === right.mode && left.uid === right.uid && left.gid === right.gid && left.nlink === right.nlink;
}

// These checks detect ordinary staging changes, not malicious concurrent writer
// control. The finalized staging tree must already be protected and quiescent.
async function directories(path) {
  const root = parse(path).root;
  const rootStat = await lstat(root, { bigint: true });
  if (!rootStat.isDirectory()) refuse('FILE_INVALID');
  const snapshots = [{ path: root, stat: rootStat }];
  let current = root;
  for (const component of path.slice(root.length).split(/[\\/]/).filter(Boolean)) {
    current = join(current, component);
    const stat = await lstat(current, { bigint: true });
    if (!stat.isDirectory()) refuse('FILE_INVALID');
    snapshots.push({ path: current, stat });
  }
  return snapshots;
}

async function checkDirectories(snapshots) {
  for (const snapshot of snapshots) {
    const stat = await lstat(snapshot.path, { bigint: true });
    // Ancestors such as /tmp may gain unrelated entries. Require the same
    // non-link directory, not unchanged directory-entry timestamps or sizes.
    if (!stat.isDirectory() || stat.dev !== snapshot.stat.dev || stat.ino !== snapshot.stat.ino || stat.mode !== snapshot.stat.mode) refuse('FILE_CHANGED');
  }
}

async function readFileBounded(path, maximumBytes, collect = false) {
  requireNofollow();
  let handle;
  let primary;
  let result;
  try {
    const parents = await directories(dirname(path));
    const named = await lstat(path, { bigint: true });
    if (!named.isFile() || named.size < 1n || named.size > BigInt(maximumBytes)) refuse('FILE_INVALID');
    handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const before = await handle.stat({ bigint: true });
    if (!before.isFile() || !same(before, named)) refuse('FILE_CHANGED');
    const hash = createHash('sha256');
    const chunk = Buffer.alloc(64 * 1024);
    const chunks = [];
    let byteLength = 0;
    while (true) {
      const { bytesRead } = await handle.read(chunk, 0, Math.min(chunk.length, maximumBytes + 1 - byteLength), null);
      if (bytesRead === 0) break;
      byteLength += bytesRead;
      if (byteLength > maximumBytes) refuse('FILE_INVALID');
      hash.update(chunk.subarray(0, bytesRead));
      if (collect) chunks.push(Buffer.from(chunk.subarray(0, bytesRead)));
    }
    const after = await handle.stat({ bigint: true });
    const finalNamed = await lstat(path, { bigint: true });
    if (!after.isFile() || !finalNamed.isFile() || BigInt(byteLength) !== before.size ||
        !same(before, after) || !same(before, finalNamed)) refuse('FILE_CHANGED');
    await checkDirectories(parents);
    // Identity evidence is private tooling state, never spread into an inventory.
    result = { byteLength, sha256: hash.digest('hex'), stat: before, parents,
      ...(collect ? { bytes: Buffer.concat(chunks, byteLength) } : {}) };
  } catch (error) {
    primary = boundedFailure(error, 'FILE_INVALID');
  } finally {
    if (handle !== undefined) {
      const owned = handle;
      handle = undefined;
      try {
        await owned.close();
      } catch {
        primary ??= failure('CLOSE_UNCONFIRMED');
        primary.cleanupUncertain = true;
      }
    }
  }
  if (primary !== undefined) throw primary;
  return result;
}

function stagingRoot(value) {
  if (typeof value !== 'string' || !isAbsolute(value) || Buffer.byteLength(value) > 4096 ||
      /[\p{Cc}\p{Cs}\u2028\u2029]/u.test(value)) refuse('ARGUMENTS_INVALID');
  return resolve(value);
}

// Metadata-only preflight. Shared parents are legitimate; a root matching any
// directory in the OTHER chain is not. This cannot detect arbitrary subtree
// bind aliases or establish the external protected/quiescent writer boundary.
async function stagingRoots(stagingDirectory, systemStagingDirectory) {
  try {
    const controller = stagingRoot(stagingDirectory);
    const system = stagingRoot(systemStagingDirectory);
    const contains = (parent, child) => child === parent || child.startsWith(parent.endsWith(sep) ? parent : `${parent}${sep}`);
    if (contains(controller, system) || contains(system, controller)) refuse('ARGUMENTS_INVALID');
    const controllerChain = await directories(controller);
    const systemChain = await directories(system);
    const identity = (left, right) => left.dev === right.dev && left.ino === right.ino;
    if (systemChain.some(({ stat }) => identity(controllerChain.at(-1).stat, stat)) ||
        controllerChain.some(({ stat }) => identity(systemChain.at(-1).stat, stat))) refuse('FILE_INVALID');
    return { controller, system, controllerChain, systemChain };
  } catch (error) {
    throw boundedFailure(error, 'FILE_INVALID');
  }
}

async function checkStagingRoots(roots) {
  const current = await stagingRoots(roots.controller, roots.system);
  for (const key of ['controllerChain', 'systemChain']) {
    if (current[key].length !== roots[key].length || current[key].some((entry, index) =>
      entry.path !== roots[key][index].path || entry.stat.dev !== roots[key][index].stat.dev ||
      entry.stat.ino !== roots[key][index].stat.ino)) refuse('FILE_CHANGED');
  }
}

// Specification records deliberately have NO byteLength or sha256 inputs.
// Caller declarations here have no controller, workload or profile authority.
function captureBytes(value) {
  try {
    if (!types.isUint8Array(value)) refuse('INVALID');
    const buffer = typedBuffer.call(value);
    const length = typedLength.call(value);
    if (!types.isArrayBuffer(buffer) || resizableBuffer?.call(buffer) === true ||
        length === 0 || length > CONTROLLER_INVENTORY_LIMITS.maxBytes) refuse('INVALID');
    return Buffer.from(new Uint8Array(buffer, typedOffset.call(value), length));
  } catch {
    refuse('INVALID');
  }
}

// Deliberately not a general Node/ELF resolver. No URL escapes, searches,
// descriptors, implicit extensions or producer-host namespace interpretation.
function routeSpelling(value, absolute = false, terminalDots = false) {
  if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value) > CONTROLLER_INVENTORY_LIMITS.pathBytes ||
      !/^[A-Za-z0-9._+@/-]+$/.test(value) || value.startsWith('/') !== absolute) refuse('INVALID');
  const parts = (absolute ? value.slice(1) : value).split('/');
  if (parts.length > 16 || parts.some((part) => part.length === 0 || Buffer.byteLength(part) > 255) ||
      (!terminalDots && ['.', '..'].includes(parts.at(-1)))) refuse('INVALID');
  return parts;
}

function supportedNamespace(parts) {
  if (['proc', 'sys', 'dev'].includes(parts[0])) refuse('INVALID');
}

function packageCandidates(edge, source) {
  const parts = edge.specifier.split('/');
  const safe = (part) => /^[a-z0-9][a-z0-9_-]{0,63}$/.test(part) && part !== 'node_modules';
  if (parts.length !== 3 || !parts[0].startsWith('@') || !safe(parts[0].slice(1)) ||
      !safe(parts[1]) || !safe(parts[2]) || !source.path.endsWith('.js') || source.path.split('/').includes('node_modules')) refuse('INVALID');
  const ancestors = source.path.split('/').slice(0, -1);
  const candidates = [];
  do {
    candidates.push([...ancestors, 'node_modules', ...parts.slice(0, 2)].join('/'));
    if (ancestors.length === 0) break;
    ancestors.pop();
  } while (true);
  if (candidates.length > 16) refuse('INVALID');
  return { candidates, name: parts.slice(0, 2).join('/'), key: `./${parts[2]}` };
}

function assertionEntry(edge, objects, mode, assertedPath) {
  const source = objects.get(edge.from);
  const target = objects.get(edge.to);
  if (mode === 'package-exact-export') {
    if (edge.mechanism !== 'import' || source.root !== 'controller' || target.root !== 'controller' ||
        source.kind !== 'javascript' || target.kind !== 'javascript') refuse('INVALID');
    const { candidates } = packageCandidates(edge, source);
    const parts = routeSpelling(assertedPath);
    if (parts.some((part) => part === '.' || part === '..') || !/^[a-z0-9][a-z0-9_-]{0,63}\.js$/.test(parts.at(-1)) ||
        parts.at(-1) === 'node_modules.js' || !candidates.includes(parts.slice(0, -1).join('/'))) refuse('INVALID');
    // Bounds are checked in candidate order at acquisition, never skipped to a farther package.
    return { mode, root: 'controller', path: assertedPath };
  }
  if (mode === 'absolute-system') {
    if (!['exec', 'interpreter', 'dependency', 'dlopen'].includes(edge.mechanism) || target.root !== 'system') refuse('INVALID');
    const parts = routeSpelling(edge.specifier, true);
    supportedNamespace(parts);
    return { mode, root: 'system', path: edge.specifier.slice(1) };
  }
  if (mode !== 'module-relative' && mode !== 'worker-module-url') refuse('INVALID');
  if (source.kind !== 'javascript' || source.root !== target.root ||
      (mode === 'module-relative' && !['import', 'require'].includes(edge.mechanism)) ||
      (mode === 'worker-module-url' && (edge.mechanism !== 'exec' || source.root !== 'controller' || target.kind !== 'javascript')) ||
      !/^(?:\.\/|\.\.\/)/.test(edge.specifier)) refuse('INVALID');
  const parts = routeSpelling(edge.specifier);
  if (!/\.[A-Za-z0-9_-]+$/.test(parts.at(-1))) refuse('INVALID');
  const resolved = source.path.split('/').slice(0, -1);
  // The initial module URL is lexical. Dotdot in a later readlink target is
  // instead processed by the component walker AFTER preceding links expand.
  for (const part of parts) {
    if (part === '.') continue;
    if (part === '..') {
      if (resolved.length === 0) refuse('INVALID');
      resolved.pop();
    } else resolved.push(part);
  }
  const path = resolved.join('/');
  routeSpelling(path);
  supportedNamespace(resolved);
  return { mode, root: source.root, path };
}

function graphProjection(value) {
  const { loadPathAssertions, ...graph } = value;
  return { ...graph, objects: graph.objects.map(({ byteLength, sha256, ...object }) => object) };
}

export function parseControllerInventorySpecification(bytes) {
  let specification;
  try {
    specification = parseCanonicalJsonBytes(captureBytes(bytes), CONTROLLER_INVENTORY_LIMITS);
    if (!Array.isArray(specification.objects) || specification.objects.length > CONTROLLER_INVENTORY_LIMITS.objects ||
        !specification.objects.every((object) => exact(object, ['id', 'root', 'path', 'kind']))) refuse('INVALID');
    const { loadPathAssertions, ...graph } = specification;
    validateControllerInventory({
      ...graph,
      objects: specification.objects.map((object) => ({ ...object, byteLength: 1, sha256: '0'.repeat(64) })),
    });
    const self = specification.objects.filter((object) => object.root === 'controller' && object.path === specificationRelativePath);
    if (self.length !== 1 || self[0].kind !== 'package-metadata' || !Array.isArray(loadPathAssertions) ||
        loadPathAssertions.length !== specification.loadEdges.length) refuse('INVALID');
    const objects = new Map(specification.objects.map((object) => [object.id, object]));
    for (const [index, assertion] of loadPathAssertions.entries()) {
      if (!exact(assertion, ['edge', 'entry', 'aliases']) || !exact(assertion.edge, edgeKeys) ||
          canonicalJson(assertion.edge) !== canonicalJson(specification.loadEdges[index]) ||
          !exact(assertion.entry, ['mode', 'root', 'path']) || !Array.isArray(assertion.aliases) || assertion.aliases.length > 16 ||
          canonicalJson(assertion.entry) !== canonicalJson(assertionEntry(assertion.edge, objects, assertion.entry.mode, assertion.entry.path))) refuse('INVALID');
      const paths = new Set();
      for (const alias of assertion.aliases) {
        if (!exact(alias, ['path', 'target']) || paths.has(alias.path)) refuse('INVALID');
        const path = routeSpelling(alias.path);
        if (path.some((part) => part === '.' || part === '..')) refuse('INVALID');
        supportedNamespace(path);
        routeSpelling(alias.target, typeof alias.target === 'string' && alias.target.startsWith('/'), true);
        if (alias.target.startsWith('/') && assertion.entry.root !== 'system') refuse('INVALID');
        paths.add(alias.path);
      }
    }
  } catch {
    refuse('INVALID');
  }
  return specification;
}

export function renderControllerInventoryModule(inventory) {
  validateControllerInventory(inventory);
  const text = canonicalJson(inventory, CONTROLLER_INVENTORY_LIMITS);
  // A string literal, never template/code interpolation. Escape HTML delimiters
  // too; quotes, backslashes and backticks in paths/specifiers remain inert data.
  const literal = JSON.stringify(text).replace(/[<>&]/g, (character) => ({ '<': '\\u003c', '>': '\\u003e', '&': '\\u0026' })[character]);
  return `// Generated from finalized controller/system staging bytes; not a trust bootstrap.\nexport const controllerInventoryText = ${literal};\n`;
}

async function literalLink(path) {
  const bytes = await readlink(path, { encoding: 'buffer' });
  if (bytes.length === 0 || bytes.length > CONTROLLER_INVENTORY_LIMITS.pathBytes) refuse('ROUTE_MISMATCH');
  let text;
  try { text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes); } catch { refuse('ROUTE_MISMATCH'); }
  if (!Buffer.from(text, 'utf8').equals(bytes)) refuse('ROUTE_MISMATCH');
  return { bytes, text };
}

async function verifyRoute(roots, assertion, target, measured, directory = false, noLeafLinks = false) {
  const root = roots[assertion.entry.root];
  const observedDirectories = [];
  if (directory || noLeafLinks) {
    const stat = await lstat(root, { bigint: true });
    if (!stat.isDirectory()) refuse('ROUTE_MISMATCH');
    observedDirectories.push({ path: root, stat });
  }
  const observedLinks = [];
  const visited = new Set();
  let pending = assertion.entry.path === '' ? [] : assertion.entry.path.split('/');
  let resolved = [];
  let terminal;
  let steps = 0;
  while (pending.length > 0) {
    if (++steps > 272) refuse('ROUTE_MISMATCH');
    const expanded = [...resolved, ...pending];
    if (expanded.length > 16 || Buffer.byteLength(expanded.join('/')) > CONTROLLER_INVENTORY_LIMITS.pathBytes) refuse('ROUTE_MISMATCH');
    const part = pending.shift();
    if (part === '.') continue;
    if (part === '..') {
      if (resolved.length === 0) refuse('ROUTE_MISMATCH');
      resolved.pop();
      continue;
    }
    const logical = [...resolved, part].join('/');
    supportedNamespace([...resolved, part]);
    const path = join(root, ...resolved, part);
    const stat = await lstat(path, { bigint: true });
    if (stat.isSymbolicLink()) {
      if (noLeafLinks && pending.length === 0) refuse('ROUTE_MISMATCH');
      if (observedLinks.length === 16 || visited.has(logical)) refuse('ROUTE_MISMATCH');
      visited.add(logical);
      const literal = await literalLink(path);
      const expected = assertion.aliases[observedLinks.length];
      if (expected === undefined || expected.path !== logical || expected.target !== literal.text) refuse('ROUTE_MISMATCH');
      const absolute = literal.text.startsWith('/');
      const parts = routeSpelling(literal.text, absolute, true);
      if (absolute) {
        if (assertion.entry.root !== 'system') refuse('ROUTE_MISMATCH');
        resolved = [];
      }
      const after = await lstat(path, { bigint: true });
      if (!after.isSymbolicLink() || !same(stat, after)) refuse('FILE_CHANGED');
      observedLinks.push({ path, stat, bytes: literal.bytes });
      pending = [...parts, ...pending];
    } else {
      resolved.push(part);
      if (pending.length > 0 || directory) {
        if (!stat.isDirectory()) refuse('ROUTE_MISMATCH');
        observedDirectories.push({ path, stat });
      } else {
        if (!stat.isFile()) refuse('ROUTE_MISMATCH');
        terminal = { path, stat };
      }
    }
  }
  if (directory) {
    const path = join(root, ...resolved);
    const stat = await lstat(path, { bigint: true });
    if (!stat.isDirectory()) refuse('ROUTE_MISMATCH');
    terminal = { path, stat };
  }
  if (terminal === undefined || (!directory && (resolved.join('/') !== target.path || !same(terminal.stat, measured.stat))) ||
      observedLinks.length !== assertion.aliases.length) refuse('ROUTE_MISMATCH');
  const evidence = { directories: observedDirectories, links: observedLinks, terminal, directory, relativePath: resolved.join('/') };
  await checkRoute(evidence);
  return evidence;
}

async function checkRoute(evidence) {
  await checkDirectories(evidence.directories);
  for (const link of evidence.links) {
    const stat = await lstat(link.path, { bigint: true });
    if (!stat.isSymbolicLink() || !same(stat, link.stat) || !(await literalLink(link.path)).bytes.equals(link.bytes)) refuse('FILE_CHANGED');
  }
  const final = await lstat(evidence.terminal.path, { bigint: true });
  if (evidence.directory) {
    if (!final.isDirectory() || final.dev !== evidence.terminal.stat.dev || final.ino !== evidence.terminal.stat.ino ||
        final.mode !== evidence.terminal.stat.mode) refuse('FILE_CHANGED');
  } else if (!final.isFile() || !same(final, evidence.terminal.stat)) refuse('FILE_CHANGED');
}

// Private, fresh namespace evidence. A link or obstruction is never absence.
async function probePackagePath(root, relativePath, evidence) {
  routeSpelling(relativePath);
  let path = root;
  const stat = await lstat(path, { bigint: true });
  if (!stat.isDirectory()) refuse('ROUTE_MISMATCH');
  const parents = [{ path, stat }];
  const parts = relativePath.split('/');
  for (const [index, part] of parts.entries()) {
    path = join(path, part);
    let stat;
    try { stat = await lstat(path, { bigint: true }); } catch (error) {
      if (ownData(error, 'code') !== 'ENOENT') throw error;
      evidence.push({ missing: path, parents });
      return undefined;
    }
    if (stat.isSymbolicLink() || (index < parts.length - 1 && !stat.isDirectory())) refuse('ROUTE_MISMATCH');
    if (stat.isDirectory()) parents.push({ path, stat });
    if (index === parts.length - 1) {
      evidence.push({ parents });
      return stat;
    }
  }
}

async function checkPackageProbes(evidence) {
  for (const probe of evidence) {
    for (const parent of probe.parents) {
      const stat = await lstat(parent.path, { bigint: true });
      if (!stat.isDirectory() || stat.dev !== parent.stat.dev || stat.ino !== parent.stat.ino || stat.mode !== parent.stat.mode) refuse('FILE_CHANGED');
    }
    if (probe.missing !== undefined) {
      try { await lstat(probe.missing, { bigint: true }); } catch (error) {
        if (ownData(error, 'code') === 'ENOENT') continue;
        throw error;
      }
      refuse('FILE_CHANGED');
    }
  }
}

async function verifyPackage(roots, assertion, source, target, specification, measurements, state) {
  const { candidates, name, key } = packageCandidates(assertion.edge, source);
  const metadata = async (path) => {
    const cached = state.metadata.get(path);
    if (cached !== undefined) return cached;
    const record = specification.objects.find((object) => object.root === 'controller' && object.path === path);
    if (record?.kind !== 'package-metadata' || state.metadata.size >= 512) refuse('ROUTE_MISMATCH');
    const measured = await readFileBounded(join(roots.controller, ...path.split('/')), packageJsonLimits.maxBytes, true);
    const original = measurements.get(record.id);
    if (!same(measured.stat, original.stat) || measured.byteLength !== original.byteLength || measured.sha256 !== original.sha256) refuse('BYTES_MISMATCH');
    state.bytes += measured.byteLength;
    if (state.bytes > 33554432) refuse('FILE_INVALID');
    let value;
    try { value = parseStrictJsonBytes(measured.bytes, packageJsonLimits); } catch { refuse('ROUTE_MISMATCH'); }
    if (value === null || Array.isArray(value) || typeof value !== 'object' || !Object.hasOwn(value, 'type') || value.type !== 'module') refuse('ROUTE_MISMATCH');
    state.metadata.set(path, value);
    return value;
  };
  let scope = source.path.split('/').slice(0, -1);
  let sourceMetadata;
  for (let probes = 0; probes < 16; probes += 1) {
    // Package scope lookup stops BEFORE node_modules, including the physical root.
    if (basename(join(roots.controller, ...scope)) === 'node_modules') break;
    const path = [...scope, 'package.json'].join('/');
    if (await probePackagePath(roots.controller, path, state.probes) !== undefined) {
      sourceMetadata = await metadata(path);
      break;
    }
    if (scope.length === 0) break;
    scope.pop();
  }
  if (sourceMetadata === undefined || (Object.hasOwn(sourceMetadata, 'name') &&
      (typeof sourceMetadata.name !== 'string' || sourceMetadata.name === name))) refuse('ROUTE_MISMATCH');
  const selected = assertion.entry.path.split('/').slice(0, -1).join('/');
  for (const candidate of candidates) {
    routeSpelling(`${candidate}/package.json`);
    supportedNamespace(candidate.split('/'));
    if (candidate === selected) break;
    if (await probePackagePath(roots.controller, candidate, state.probes) !== undefined) refuse('ROUTE_MISMATCH');
  }
  const prefix = { ...assertion, entry: { ...assertion.entry, path: selected } };
  const directory = await verifyRoute(roots, prefix, undefined, undefined, true);
  state.routes.push(directory);
  // Physical basename is essential when the role-relative result is empty.
  if (basename(directory.terminal.path) === 'node_modules') refuse('ROUTE_MISMATCH');
  const packagePath = [directory.relativePath, 'package.json'].filter(Boolean).join('/');
  const value = await metadata(packagePath);
  if (!Object.hasOwn(value, 'name') || value.name !== name || !Object.hasOwn(value, 'exports') || value.exports === null ||
      typeof value.exports !== 'object' || Array.isArray(value.exports) ||
      Object.keys(value.exports).some((entry) => entry !== '.' && !entry.startsWith('./')) || !Object.hasOwn(value.exports, key)) refuse('ROUTE_MISMATCH');
  const exported = value.exports[key];
  if (typeof exported !== 'string' || !/^\.\/[a-z0-9][a-z0-9_-]{0,63}\.js$/.test(exported) || exported === './node_modules.js') refuse('ROUTE_MISMATCH');
  const leaf = exported.slice(2);
  if (assertion.entry.path !== `${selected}/${leaf}` || target.path !== [directory.relativePath, leaf].filter(Boolean).join('/')) refuse('ROUTE_MISMATCH');
  const record = specification.objects.find((object) => object.root === 'controller' && object.path === packagePath);
  state.routes.push(await verifyRoute(roots, { ...assertion, entry: { ...assertion.entry, path: `${selected}/package.json` } },
    record, measurements.get(record.id), false, true));
  state.routes.push(await verifyRoute(roots, assertion, target, measurements.get(target.id), false, true));
}

async function acquireSpecification(roots, specificationBytes, specification, inventory) {
  const measurements = new Map();
  const objects = [];
  let total = 0;
  for (const object of specification.objects) {
    const committed = inventory?.objects.find((entry) => entry.id === object.id);
    const self = object.root === 'controller' && object.path === specificationRelativePath;
    const maximumBytes = Math.min(committed?.byteLength ?? CONTROLLER_INVENTORY_LIMITS.objectBytes,
      self ? CONTROLLER_INVENTORY_LIMITS.maxBytes : CONTROLLER_INVENTORY_LIMITS.objectBytes,
      CONTROLLER_INVENTORY_LIMITS.totalObjectBytes - total);
    const measured = await readFileBounded(join(roots[object.root], ...object.path.split('/')), maximumBytes, self);
    total += measured.byteLength;
    if (total > CONTROLLER_INVENTORY_LIMITS.totalObjectBytes) refuse('FILE_INVALID');
    if (committed && (measured.byteLength !== committed.byteLength || measured.sha256 !== committed.sha256)) refuse('BYTES_MISMATCH');
    if (self && !measured.bytes.equals(specificationBytes)) refuse('BYTES_MISMATCH');
    measurements.set(object.id, measured);
    objects.push({ ...object, byteLength: measured.byteLength, sha256: measured.sha256 });
  }
  const byId = new Map(specification.objects.map((object) => [object.id, object]));
  const routes = [];
  const packages = { metadata: new Map(), bytes: 0, probes: [], routes };
  for (const assertion of specification.loadPathAssertions) {
    if (assertion.entry.mode === 'package-exact-export') {
      await verifyPackage(roots, assertion, byId.get(assertion.edge.from), byId.get(assertion.edge.to), specification, measurements, packages);
    } else routes.push(await verifyRoute(roots, assertion, byId.get(assertion.edge.to), measurements.get(assertion.edge.to)));
  }
  for (const route of routes) await checkRoute(route);
  await checkPackageProbes(packages.probes);
  for (const object of specification.objects) {
    const measured = measurements.get(object.id);
    await checkDirectories(measured.parents);
    const final = await lstat(join(roots[object.root], ...object.path.split('/')), { bigint: true });
    if (!final.isFile() || !same(final, measured.stat)) refuse('FILE_CHANGED');
  }
  await checkStagingRoots(roots);
  return objects;
}

// Independent fresh byte, specification-commitment and declared-route acquisition.
// Neither complete loader closure nor native signature provenance follows.
export async function verifyControllerInventoryStaging({ stagingDirectory, systemStagingDirectory, inventoryBytes, specificationBytes }) {
  requireNofollow();
  const capturedSpecification = captureBytes(specificationBytes);
  const capturedInventory = captureBytes(inventoryBytes);
  const roots = await stagingRoots(stagingDirectory, systemStagingDirectory);
  const inventory = parseControllerInventory(capturedInventory);
  const specification = parseControllerInventorySpecification(capturedSpecification);
  if (canonicalJson(graphProjection(inventory), CONTROLLER_INVENTORY_LIMITS) !==
      canonicalJson(graphProjection(specification), CONTROLLER_INVENTORY_LIMITS)) refuse('BYTES_MISMATCH');
  try {
    await acquireSpecification(roots, capturedSpecification, specification, inventory);
  } catch (error) {
    throw boundedFailure(error, 'FILE_INVALID');
  }
  return inventory;
}

export async function buildControllerInventory({ stagingDirectory, systemStagingDirectory, specificationBytes }) {
  requireNofollow();
  const capturedSpecification = captureBytes(specificationBytes);
  const roots = await stagingRoots(stagingDirectory, systemStagingDirectory);
  return buildInventory(roots, capturedSpecification);
}

async function buildInventory(roots, specificationBytes) {
  const specification = parseControllerInventorySpecification(specificationBytes);
  let objects;
  try {
    objects = await acquireSpecification(roots, specificationBytes, specification);
  } catch (error) {
    throw boundedFailure(error, 'FILE_INVALID');
  }
  const { loadPathAssertions, ...graph } = specification;
  const inventory = validateControllerInventory({ ...graph, objects });
  const inventoryText = canonicalJson(inventory, CONTROLLER_INVENTORY_LIMITS);
  const moduleText = renderControllerInventoryModule(inventory);
  const outputPath = join(roots.controller, outputRelativePath);
  let handle;
  let created;
  let outputCreated = false;
  try {
    const parents = await directories(dirname(outputPath));
    await checkStagingRoots(roots);
    // No placeholder, directory creation, overwrite or caller-selected output.
    handle = await open(outputPath, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o444);
    outputCreated = true;
    created = await handle.stat({ bigint: true });
    await handle.writeFile(moduleText, 'utf8');
    await handle.sync();
    const owned = handle;
    handle = undefined;
    try {
      await owned.close();
    } catch {
      const error = failure('CLOSE_UNCONFIRMED');
      error.cleanupUncertain = true;
      throw error;
    }
    await checkDirectories(parents);
    await verifyControllerInventoryStaging({ stagingDirectory: roots.controller, systemStagingDirectory: roots.system,
      inventoryBytes: Buffer.from(inventoryText), specificationBytes });
    await checkStagingRoots(roots);
    const generated = await readFileBounded(outputPath, CONTROLLER_INVENTORY_LIMITS.moduleBytes, true);
    if (!generated.bytes.equals(Buffer.from(moduleText))) refuse('BYTES_MISMATCH');
    return { inventory, inventoryText, outputPath };
  } catch (error) {
    const primary = boundedFailure(error, 'OUTPUT_INVALID');
    if (handle !== undefined) {
      const owned = handle;
      handle = undefined;
      try {
        await owned.close();
      } catch {
        primary.cleanupUncertain = true;
      }
    }
    if (created !== undefined) {
      try {
        const named = await lstat(outputPath, { bigint: true });
        if (named.isFile() && named.dev === created.dev && named.ino === created.ino) await unlink(outputPath);
        else primary.cleanupUncertain = true;
      } catch (cleanupError) {
        if (ownData(cleanupError, 'code') !== 'ENOENT') primary.cleanupUncertain = true;
      }
    } else if (outputCreated) {
      primary.cleanupUncertain = true;
    }
    throw primary;
  }
}

async function main() {
  try {
    const args = process.argv.slice(2);
    if (args.length !== 6 || args[0] !== '--staging' || args[2] !== '--system-staging' || args[4] !== '--specification') refuse('ARGUMENTS_INVALID');
    requireNofollow();
    const roots = await stagingRoots(args[1], args[3]);
    const specificationPath = stagingRoot(args[5]);
    const { bytes } = await readFileBounded(specificationPath, CONTROLLER_INVENTORY_LIMITS.maxBytes, true);
    const result = await buildInventory(roots, bytes);
    process.stdout.write(`${JSON.stringify({ kind: 'controller-code-inventory-tooling', objects: result.inventory.objects.length, qualified: false })}\n`);
  } catch (error) {
    const primary = boundedFailure(error, 'ARGUMENTS_INVALID');
    process.stderr.write(`${JSON.stringify({ kind: 'controller-code-inventory-refusal', code: primary.code,
      ...(primary.cleanupUncertain === true ? { cleanupUncertain: true } : {}) })}\n`);
    process.exitCode = 1;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
