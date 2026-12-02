import { createHash } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { lstat, open, realpath } from 'node:fs/promises';
import { createServer } from 'node:http';
import { dirname, isAbsolute, join, parse, resolve, sep } from 'node:path';
import semver from 'semver';
import { assertStrictText, canonicalJsonBytes, parseStrictJsonBytes, utf8Compare } from '@gjc-remote/shared/strict-json';
import { parseBunProductionLock } from '../src/service-production-closure.js';

export const FOREGROUND_OFFLINE_LIMITS = Object.freeze({
  lockBytes: 16 * 1024 * 1024,
  catalogBytes: 32 * 1024 * 1024,
  packages: 100_000,
  tarballBytes: 256 * 1024 * 1024,
  totalTarballBytes: 2 * 1024 * 1024 * 1024,
  metadataBytes: 1024 * 1024,
  pathBytes: 4096,
  pathSegments: 64,
  headerBytes: 16 * 1024,
  connections: 8,
  requestTimeoutMs: 10_000,
  lifetimeMs: 10 * 60_000,
});

const ADMISSIONS = new WeakMap();
const ROLES = ['bot', 'daemon'];
const METADATA_FIELDS = new Set([
  'dependencies', 'optionalDependencies', 'peerDependencies', 'optionalPeers',
  'os', 'cpu', 'libc', 'bin',
]);
const JSON_LIMITS = Object.freeze({
  maxBytes: FOREGROUND_OFFLINE_LIMITS.catalogBytes,
  maxDepth: 64,
  maxNodes: 2_000_000,
});
const WORKSPACES = new Map([
  ['bot', '@gjc-remote/bot'],
  ['daemon', '@gjc-remote/daemon'],
  ['native-control', '@gjc-remote/native-control'],
  ['shared', '@gjc-remote/shared'],
]);

function fail(code) {
  const error = new Error(`FOREGROUND_OFFLINE_${code}`);
  error.name = 'ForegroundOfflineInputError';
  error.code = error.message;
  throw error;
}

function plain(value) {
  return value !== null && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype;
}

function exact(value, keys) {
  return plain(value) && Reflect.ownKeys(value).length === keys.length && keys.every((key) => {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    return descriptor?.enumerable && Object.hasOwn(descriptor, 'value');
  });
}

function hash(bytes, algorithm = 'sha256') {
  return createHash(algorithm).update(bytes).digest('hex');
}

function freeze(value) {
  if (value !== null && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value;
}

function packageName(value) {
  return typeof value === 'string' && value.length <= 214 &&
    /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/.test(value);
}

function identityKey(value) {
  return `${value.name}@${value.version}\0${value.integrity}`;
}

function lockChain(key) {
  if (typeof key !== 'string' || Buffer.byteLength(key) > FOREGROUND_OFFLINE_LIMITS.pathBytes) fail('LOCK_INVALID');
  const segments = key.split('/');
  const names = [];
  for (let index = 0; index < segments.length; index += 1) {
    const name = segments[index].startsWith('@') ? `${segments[index]}/${segments[++index]}` : segments[index];
    if (!packageName(name)) fail('LOCK_INVALID');
    names.push(name);
  }
  if (segments.length > FOREGROUND_OFFLINE_LIMITS.pathSegments) fail('LOCK_INVALID');
  return names;
}

function rules(value) {
  if (value === undefined) return [];
  const values = typeof value === 'string' ? [value] : value;
  if (!Array.isArray(values) || values.length === 0 || values.some((item) =>
    typeof item !== 'string' || !/^!?[a-z0-9_-]+$/.test(item))) fail('LOCK_INVALID');
  return values;
}

function applies(metadata) {
  const matches = (values, target) => !values.includes(`!${target}`) &&
    (values.every((item) => item.startsWith('!')) || values.includes(target));
  return matches(rules(metadata.os), 'win32') && matches(rules(metadata.cpu), 'x64');
}

function metadataEdges(metadata) {
  const edges = [];
  for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies']) {
    const entries = metadata[field] === undefined ? {} : metadata[field];
    if (!plain(entries)) fail('LOCK_INVALID');
    for (const [name, specifier] of Object.entries(entries)) {
      if (!packageName(name) || typeof specifier !== 'string' || specifier.length > 4096 ||
          semver.validRange(specifier) === null) fail('LOCK_INVALID');
      edges.push({ name, specifier, optional: field === 'optionalDependencies', peer: field === 'peerDependencies' });
    }
  }
  const optionalPeers = metadata.optionalPeers === undefined ? [] : metadata.optionalPeers;
  if (!Array.isArray(optionalPeers) || new Set(optionalPeers).size !== optionalPeers.length ||
      optionalPeers.some((name) => !packageName(name) || !Object.hasOwn(metadata.peerDependencies ?? {}, name))) {
    fail('LOCK_INVALID');
  }
  for (const edge of edges) if (edge.peer && optionalPeers.includes(edge.name)) edge.optional = true;
  return edges;
}

function validateMetadata(metadata) {
  if (Object.keys(metadata).some((key) => !METADATA_FIELDS.has(key))) fail('LOCK_INVALID');
  metadataEdges(metadata);
  for (const field of ['os', 'cpu', 'libc']) rules(metadata[field]);
  if (metadata.bin !== undefined) {
    const bins = typeof metadata.bin === 'string' ? [metadata.bin] :
      plain(metadata.bin) ? Object.values(metadata.bin) : null;
    if (!bins || bins.some((value) => typeof value !== 'string' || value.length === 0 ||
        Buffer.byteLength(value) > FOREGROUND_OFFLINE_LIMITS.pathBytes)) fail('LOCK_INVALID');
  }
  const bytes = canonicalJsonBytes(metadata, { maxDepth: 64, maxNodes: 100_000 });
  if (bytes.length > FOREGROUND_OFFLINE_LIMITS.metadataBytes) fail('LOCK_INVALID');
  return bytes;
}

// Resolve lock locations, not merely the highest satisfying version of a name.
// This admission graph is independent of both catalog roles and installed trees.
function requiredPackages(lock) {
  const locations = new Map();
  const workspaces = new Map();
  const metadataByIdentity = new Map();
  for (const [path, name] of WORKSPACES) {
    const metadata = lock.lock.workspaces[path];
    if (!plain(metadata) || metadata.name !== name || semver.valid(metadata.version) !== metadata.version ||
        lock.workspaces.get(name)?.workspace !== path) fail('LOCK_INVALID');
    metadataEdges(metadata);
    workspaces.set(name, { key: name, name, version: metadata.version, metadata });
  }
  if (Object.keys(lock.lock.packages).length > FOREGROUND_OFFLINE_LIMITS.packages) fail('LIMIT_EXCEEDED');
  for (const records of lock.identities.values()) {
    for (const record of records) {
      const chain = lockChain(record.key);
      if (!packageName(record.name) || chain.at(-1) !== record.name) fail('LOCK_INVALID');
      const metadataBytes = validateMetadata(record.metadata);
      const identity = identityKey(record);
      const previous = metadataByIdentity.get(identity);
      if (previous && !previous.equals(metadataBytes)) fail('LOCK_INVALID');
      metadataByIdentity.set(identity, metadataBytes);
      locations.set(record.key, record);
    }
  }
  const required = new Map();
  for (const role of ROLES) {
    const queue = [workspaces.get(WORKSPACES.get(role))];
    const seen = new Set();
    for (let index = 0; index < queue.length; index += 1) {
      const consumer = queue[index];
      if (seen.has(consumer.key)) continue;
      seen.add(consumer.key);
      if (consumer.integrity !== undefined) {
        const identity = identityKey(consumer);
        let item = required.get(identity);
        if (!item) {
          item = { ...consumer, roles: new Set(), lockKeys: new Set() };
          required.set(identity, item);
        }
        item.roles.add(role);
        item.lockKeys.add(consumer.key);
      }
      for (const edge of metadataEdges(consumer.metadata)) {
        const workspace = workspaces.get(edge.name);
        if (workspace) {
          if (!semver.satisfies(workspace.version, edge.specifier)) fail('CLOSURE_INVALID');
          queue.push(workspace);
          continue;
        }
        const chain = lockChain(consumer.key);
        let selected;
        for (let depth = chain.length; depth >= 0; depth -= 1) {
          const candidate = [...chain.slice(0, depth), edge.name].join('/');
          if (locations.has(candidate)) {
            selected = locations.get(candidate);
            break;
          }
        }
        if (!selected) {
          if (edge.optional && (edge.peer || !(lock.names.get(edge.name) ?? []).some((record) =>
            semver.satisfies(record.version, edge.specifier) && applies(record.metadata)))) continue;
          fail('CLOSURE_INVALID');
        }
        if (!semver.satisfies(selected.version, edge.specifier)) fail('CLOSURE_INVALID');
        if (!applies(selected.metadata)) {
          if (edge.optional) continue;
          fail('CLOSURE_INVALID');
        }
        queue.push(selected);
      }
    }
  }
  const versions = new Map();
  for (const item of required.values()) {
    const version = `${item.name}@${item.version}`;
    if (versions.has(version) && versions.get(version) !== item.integrity) fail('LOCK_INVALID');
    versions.set(version, item.integrity);
  }
  return required;
}

function localAbsolutePath(value) {
  try { assertStrictText(value, 'offline catalog path', FOREGROUND_OFFLINE_LIMITS.pathBytes); } catch { fail('PATH_INVALID'); }
  if (typeof value !== 'string' || !isAbsolute(value) || /^[\\/]{2}/.test(value) ||
      Buffer.byteLength(value) > FOREGROUND_OFFLINE_LIMITS.pathBytes || /[\x00-\x1f\x7f]/.test(value)) fail('PATH_INVALID');
  if (process.platform === 'win32' && !/^[A-Za-z]:[\\/]/.test(value)) fail('PATH_INVALID');
  const parts = value.slice(parse(value).root.length).split(/[\\/]/);
  if (parts.length > FOREGROUND_OFFLINE_LIMITS.pathSegments || parts.some((part) =>
    part === '' || part === '.' || part === '..' || /[<>:"|?*]|[. ]$/.test(part) ||
    /^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:[ .]|$)/i.test(part))) fail('PATH_INVALID');
  return resolve(value);
}

function samePath(left, right) {
  return process.platform === 'win32' ? left.toLowerCase() === right.toLowerCase() : left === right;
}

async function noLinks(path) {
  let current = parse(path).root;
  const parts = path.slice(current.length).split(sep);
  for (let index = 0; index < parts.length; index += 1) {
    current = join(current, parts[index]);
    const facts = await lstat(current, { bigint: true });
    if (facts.isSymbolicLink() || (index !== parts.length - 1 && !facts.isDirectory())) fail('PATH_INVALID');
  }
  if (!samePath(await realpath(path), path)) fail('PATH_INVALID');
}

function sameFile(left, right) {
  return ['dev', 'ino', 'size', 'mode', 'nlink', 'mtimeNs', 'ctimeNs'].every((field) => left[field] === right[field]);
}

async function readRegular(path, maximum, expectedSize) {
  let handle;
  try {
    await noLinks(path);
    const before = await lstat(path, { bigint: true });
    if (!before.isFile() || before.nlink !== 1n || before.size <= 0n || before.size > BigInt(maximum) ||
        (expectedSize !== undefined && before.size !== BigInt(expectedSize))) fail('FILE_INVALID');
    const flags = fsConstants.O_RDONLY | (process.platform === 'win32' ? 0 :
      (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0));
    handle = await open(path, flags);
    if (!sameFile(before, await handle.stat({ bigint: true }))) fail('FILE_INVALID');
    const bytes = Buffer.alloc(Number(before.size));
    let offset = 0;
    while (offset < bytes.length) {
      const result = await handle.read(bytes, offset, Math.min(64 * 1024, bytes.length - offset), offset);
      if (result.bytesRead === 0) fail('FILE_INVALID');
      offset += result.bytesRead;
    }
    if ((await handle.read(Buffer.alloc(1), 0, 1, offset)).bytesRead !== 0) fail('FILE_INVALID');
    await noLinks(path);
    if (!sameFile(before, await handle.stat({ bigint: true })) ||
        !sameFile(before, await lstat(path, { bigint: true }))) fail('FILE_INVALID');
    return bytes;
  } catch (error) {
    if (error?.name === 'ForegroundOfflineInputError') throw error;
    fail('FILE_INVALID');
  } finally {
    await handle?.close();
  }
}

/** Admit the complete bot/daemon production union without unpacking or executing inputs. */
export async function admitForegroundOfflineInputs(input) {
  if (!exact(input, ['catalogPath', 'lockBytes', 'sourceCommit'])) fail('INPUT_INVALID');
  const { catalogPath: suppliedPath, lockBytes: suppliedLock, sourceCommit } = input;
  if (!Buffer.isBuffer(suppliedLock) || suppliedLock.length === 0 || suppliedLock.length > FOREGROUND_OFFLINE_LIMITS.lockBytes ||
      typeof sourceCommit !== 'string' || !/^[0-9a-f]{40}$/.test(sourceCommit)) fail('INPUT_INVALID');
  const catalogPath = localAbsolutePath(suppliedPath);
  const lockBytes = Buffer.from(suppliedLock);
  let lock;
  try { lock = parseBunProductionLock(lockBytes); } catch { fail('LOCK_INVALID'); }
  let required;
  try { required = requiredPackages(lock); } catch (error) {
    if (error?.name === 'ForegroundOfflineInputError') throw error;
    fail('LOCK_INVALID');
  }
  const catalogBytes = await readRegular(catalogPath, FOREGROUND_OFFLINE_LIMITS.catalogBytes);
  let catalog;
  try { catalog = parseStrictJsonBytes(catalogBytes, JSON_LIMITS); } catch { fail('CATALOG_INVALID'); }
  if (!exact(catalog, ['format', 'commit', 'lockSha256', 'target', 'packages']) || catalog.format !== 1 ||
      catalog.commit !== sourceCommit || catalog.lockSha256 !== hash(lockBytes) || catalog.target !== 'win32-x64' ||
      !Array.isArray(catalog.packages) || catalog.packages.length === 0 ||
      catalog.packages.length > FOREGROUND_OFFLINE_LIMITS.packages) fail('CATALOG_INVALID');
  if (catalog.packages.length !== required.size) fail('CLOSURE_INVALID');
  let totalTarballBytes = 0;
  const selected = new Map();
  for (const entry of catalog.packages) {
    if (!exact(entry, ['name', 'version', 'integrity', 'roles', 'file', 'bytes']) || !packageName(entry.name) ||
        typeof entry.version !== 'string' || semver.valid(entry.version) !== entry.version ||
        typeof entry.integrity !== 'string') fail('CATALOG_INVALID');
    const identity = identityKey(entry);
    const locked = required.get(identity);
    if (!locked || selected.has(identity)) fail('CLOSURE_INVALID');
    const roles = [...locked.roles].sort(utf8Compare);
    if (!Array.isArray(entry.roles) || entry.roles.length !== roles.length ||
        new Set(entry.roles).size !== roles.length || entry.roles.some((role) => !roles.includes(role))) fail('CLOSURE_INVALID');
    const sha512 = Buffer.from(locked.integrity.slice(7), 'base64').toString('hex');
    if (entry.file !== `sha512/${sha512}.tgz`) fail('PATH_INVALID');
    if (!Number.isSafeInteger(entry.bytes) || entry.bytes <= 0 || entry.bytes > FOREGROUND_OFFLINE_LIMITS.tarballBytes) {
      fail('LIMIT_EXCEEDED');
    }
    totalTarballBytes += entry.bytes;
    if (!Number.isSafeInteger(totalTarballBytes) || totalTarballBytes > FOREGROUND_OFFLINE_LIMITS.totalTarballBytes) {
      fail('LIMIT_EXCEEDED');
    }
    selected.set(identity, { entry, locked, roles });
  }
  // Check the entire claimed budget before allocating even the first tarball.
  const privatePackages = [];
  const inventory = [];
  for (const { entry, locked, roles } of [...selected.values()].sort((a, b) => utf8Compare(identityKey(a.entry), identityKey(b.entry)))) {
    const bytes = await readRegular(join(dirname(catalogPath), ...entry.file.split('/')), FOREGROUND_OFFLINE_LIMITS.tarballBytes, entry.bytes);
    if (`sha512-${createHash('sha512').update(bytes).digest('base64')}` !== locked.integrity) fail('HASH_INVALID');
    privatePackages.push({ name: locked.name, version: locked.version, integrity: locked.integrity, metadata: locked.metadata, bytes });
    inventory.push({
      name: locked.name, version: locked.version, integrity: locked.integrity,
      roles, lockKeys: [...locked.lockKeys].sort(utf8Compare), file: entry.file, bytes: bytes.length, sha256: hash(bytes),
    });
  }
  const admission = freeze({
    format: 1, target: 'win32-x64', sourceCommit,
    lockSha256: hash(lockBytes), catalogSha256: hash(catalogBytes),
    packageCount: inventory.length, totalTarballBytes, packages: inventory,
  });
  ADMISSIONS.set(admission, privatePackages);
  return admission;
}

function responseRoutes(packages, registryUrl) {
  const routes = new Map();
  const names = new Map();
  let metadataTotal = 0;
  for (const item of packages) {
    const tarballPath = `/${item.name}/-/${item.name.split('/').at(-1)}-${item.version}.tgz`;
    const metadata = { name: item.name, version: item.version };
    for (const field of METADATA_FIELDS) if (field !== 'optionalPeers' && item.metadata[field] !== undefined) {
      metadata[field] = item.metadata[field];
    }
    if (item.metadata.optionalPeers?.length) metadata.peerDependenciesMeta = Object.fromEntries(
      item.metadata.optionalPeers.map((name) => [name, { optional: true }]),
    );
    metadata.dist = {
      tarball: `${registryUrl}${tarballPath}`, integrity: item.integrity, shasum: hash(item.bytes, 'sha1'),
    };
    if (!names.has(item.name)) names.set(item.name, {});
    names.get(item.name)[item.version] = metadata;
    routes.set(tarballPath, { bytes: item.bytes, type: 'application/octet-stream' });
    const bytes = canonicalJsonBytes(metadata, { maxDepth: 64, maxNodes: 100_000 });
    if (bytes.length > FOREGROUND_OFFLINE_LIMITS.metadataBytes) fail('LIMIT_EXCEEDED');
    metadataTotal += bytes.length;
    routes.set(`/${item.name}/${item.version}`, { bytes, type: 'application/json' });
  }
  for (const [name, versions] of names) {
    const bytes = canonicalJsonBytes({ name, versions }, { maxDepth: 64, maxNodes: 1_000_000 });
    if (bytes.length > FOREGROUND_OFFLINE_LIMITS.metadataBytes) fail('LIMIT_EXCEEDED');
    metadataTotal += bytes.length;
    routes.set(`/${name}`, { bytes, type: 'application/json' });
  }
  if (metadataTotal > FOREGROUND_OFFLINE_LIMITS.catalogBytes) fail('LIMIT_EXCEEDED');
  return routes;
}

/** Serve only admitted snapshots. Installation, lifecycle policy and egress denial belong to the caller. */
export async function startForegroundOfflineRegistry(admission) {
  const packages = ADMISSIONS.get(admission);
  if (!packages) fail('ADMISSION_INVALID');
  const requestLimit = 8 * admission.packageCount + 32;
  let requests = 0;
  let peakConnections = 0;
  let closed = false;
  let failure = null;
  let routes = new Map();
  let lifetime;
  let closing;
  const sockets = new Set();
  const server = createServer({ maxHeaderSize: FOREGROUND_OFFLINE_LIMITS.headerBytes });
  const snapshot = () => Object.freeze({ requests, requestLimit, peakConnections, closed, failure });
  const recordFailure = (code) => { failure ??= `FOREGROUND_OFFLINE_${code}`; };
  const close = () => {
    if (closing) return closing;
    closed = true;
    clearTimeout(lifetime);
    closing = new Promise((done) => {
      server.close(() => { routes.clear(); done(snapshot()); });
      for (const socket of sockets) socket.destroy();
    });
    return closing;
  };
  const stopAfterResponse = (response) => {
    // Stop accepting immediately; retain this response until its bytes are flushed.
    server.close();
    response.once('finish', () => { void close(); });
    response.once('close', () => { void close(); });
  };
  const reply = (request, response, status, bytes, type = 'text/plain') => {
    response.writeHead(status, {
      'Content-Type': type, 'Content-Length': bytes.length,
      'Cache-Control': 'no-store', Connection: 'close', 'X-Content-Type-Options': 'nosniff',
    });
    response.end(request.method === 'HEAD' ? undefined : bytes);
  };
  const refuse = (request, response, status, code) => {
    recordFailure(code);
    stopAfterResponse(response);
    reply(request, response, status, Buffer.from(`${code}\n`));
  };
  let authority;
  const serve = (request, response) => {
    if (closed || requests >= requestLimit) {
      refuse(request, response, 429, 'REQUEST_LIMIT');
      return;
    }
    requests += 1;
    if (requests === requestLimit) stopAfterResponse(response);
    const hosts = request.rawHeaders.filter((_, index) => index % 2 === 0 && request.rawHeaders[index].toLowerCase() === 'host');
    if (request.socket.remoteAddress !== '127.0.0.1' || hosts.length !== 1 || request.headers.host !== authority) {
      refuse(request, response, 400, 'REQUEST_INVALID');
      return;
    }
    if (!['GET', 'HEAD'].includes(request.method) || request.headers.expect !== undefined ||
        request.headers.upgrade !== undefined || request.headers['transfer-encoding'] !== undefined ||
        (request.headers['content-length'] !== undefined && request.headers['content-length'] !== '0')) {
      refuse(request, response, 405, 'REQUEST_INVALID');
      return;
    }
    let path;
    try { path = decodeURIComponent(request.url); } catch {
      refuse(request, response, 400, 'REQUEST_INVALID');
      return;
    }
    if (Buffer.byteLength(request.url) > FOREGROUND_OFFLINE_LIMITS.pathBytes || !path.startsWith('/') ||
        path.startsWith('//') || /[\\%?#\x00-\x20\x7f]/.test(path) ||
        path.split('/').some((part) => part === '.' || part === '..')) {
      refuse(request, response, 400, 'REQUEST_INVALID');
      return;
    }
    const route = routes.get(path);
    if (!route) {
      refuse(request, response, 404, 'REQUEST_UNKNOWN');
      return;
    }
    reply(request, response, 200, route.bytes, route.type);
  };
  server.on('request', serve);
  server.on('checkContinue', serve);
  server.on('checkExpectation', serve);
  const refuseTunnel = (_request, socket) => {
    if (requests < requestLimit) requests += 1;
    recordFailure('REQUEST_INVALID');
    server.close();
    socket.end('HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n', () => { void close(); });
    socket.once('close', () => { void close(); });
  };
  server.on('connect', refuseTunnel);
  server.on('upgrade', refuseTunnel);
  server.on('clientError', (_error, socket) => {
    if (requests < requestLimit) requests += 1;
    recordFailure('REQUEST_INVALID');
    socket.destroy();
    void close();
  });
  server.on('dropRequest', (_request, socket) => {
    if (requests < requestLimit) requests += 1;
    recordFailure('REQUEST_INVALID');
    socket.destroy();
    void close();
  });
  server.on('drop', () => { recordFailure('CONNECTION_LIMIT'); void close(); });
  server.on('connection', (socket) => {
    if (closed) { socket.destroy(); return; }
    sockets.add(socket);
    peakConnections = Math.max(peakConnections, sockets.size);
    socket.once('close', () => sockets.delete(socket));
    socket.setTimeout(FOREGROUND_OFFLINE_LIMITS.requestTimeoutMs, () => {
      recordFailure('REQUEST_TIMEOUT');
      void close();
    });
  });
  server.maxConnections = FOREGROUND_OFFLINE_LIMITS.connections;
  server.maxRequestsPerSocket = 1;
  server.headersTimeout = FOREGROUND_OFFLINE_LIMITS.requestTimeoutMs;
  server.requestTimeout = FOREGROUND_OFFLINE_LIMITS.requestTimeoutMs;
  server.keepAliveTimeout = 1;
  server.on('error', () => { recordFailure('REGISTRY_FAILED'); void close(); });
  try {
    await new Promise((done, reject) => {
      server.once('error', reject);
      server.listen({ host: '127.0.0.1', port: 0, exclusive: true }, () => {
        server.removeListener('error', reject);
        done();
      });
    });
    authority = `127.0.0.1:${server.address().port}`;
    const registryUrl = `http://${authority}`;
    routes = responseRoutes(packages, registryUrl);
    lifetime = setTimeout(() => { recordFailure('REGISTRY_TIMEOUT'); void close(); }, FOREGROUND_OFFLINE_LIMITS.lifetimeMs);
    lifetime.unref();
    return Object.freeze({ registryUrl, admission, requestLimit, snapshot, close });
  } catch (error) {
    await close();
    if (error?.name === 'ForegroundOfflineInputError') throw error;
    fail('REGISTRY_FAILED');
  }
}
