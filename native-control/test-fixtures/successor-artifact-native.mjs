// In-memory model of the artifact part of the private Linux x64 successor native
// surface (open_successor_artifact_root, open_service_directory,
// list_service_directory, begin/write/finish_service_artifact_write,
// seal_service_directory, publish_service_directory_no_replace and
// close_service_handle). It models only what addon.cc enforces for these calls:
// the three-lock gate, the artifact lock operand, handle parent/child counts,
// create-new, writer size and digest checks, sealing by exact identity and
// children first, and no-replace publication. Writer retirement markers compare
// each call's native-close counter delta. It does not model the file system,
// ACL application, depth bounds or any call outside the nine above.
// Every call lands in an ordered log; any call can be made to fail or to run a
// hook at its n-th invocation.
import { createHash } from 'node:crypto';

export const ARTIFACT_NATIVE_METHODS = Object.freeze([
  'open_successor_artifact_root', 'open_service_directory', 'list_service_directory',
  'begin_service_artifact_write', 'write_service_artifact_chunk', 'finish_service_artifact_write',
  'seal_service_directory', 'publish_service_directory_no_replace', 'close_service_handle',
]);
export const MUTATING_METHODS = Object.freeze([
  'open_service_directory', 'begin_service_artifact_write', 'write_service_artifact_chunk',
  'finish_service_artifact_write', 'seal_service_directory', 'publish_service_directory_no_replace',
]);

const CHUNK_MAX = 1024 * 1024;
const SCRATCH = /^gjc-first-install-daemon-[0-9a-f]{64}-[0-9a-f]{32}-application$/;
const sha256 = (value) => createHash('sha256').update(value).digest('hex');

function refusal(code, operation, writes = 0, ambiguous = false, writerConsumed = undefined) {
  const error = Object.assign(new Error(code), { code, operation, writes, ambiguous });
  if (typeof writerConsumed === 'boolean') {
    Object.defineProperty(error, 'writerConsumed', { value: writerConsumed, configurable: true });
  }
  return error;
}

class Handle {
  constructor(id, kind, node, parent, label = null) {
    Object.assign(this, { id, kind, node, parent, label, children: 0, closed: false, nativeClosed: 0 });
  }
}

class Node {
  constructor(name, kind, identity, parent) {
    Object.assign(this, { name, kind, identity, parent, children: new Map(), size: 0, sha256: null });
  }
}

export function createSuccessorArtifactNative({ device = '64768', releasesDevice = device, releasesInode = null, sameVolume = true } = {}) {
  let inodes = 100;
  let handles = 0;
  const log = [];
  const counts = new Map();
  const hooks = [];
  const tampers = [];
  const held = new Set(['artifact', 'shared-template', 'service-key']);
  const all = [];
  let totalWrites = 0;
  let badCloses = 0;

  const identity = (profile, mode, deviceId = device) => ({
    profile, kind: 'linux-service-object-v1', device: deviceId, inode: String(inodes += 1), mode, owner: 'uid:0',
    securitySha256: sha256(`${profile}:${inodes}`),
  });
  const root = (kind, deviceId) => new Node(kind, 'root', identity('service-release-directory', 0o040550, deviceId), null);
  const roots = { staging: root('staging', device), releases: root('releases', releasesDevice) };
  if (releasesInode !== null) roots.releases.identity.inode = releasesInode;
  const make = (kind, node, parent, label) => {
    const handle = new Handle(handles += 1, kind, node, parent, label);
    all.push(handle);
    return handle;
  };
  const control = make('control', null, null, 'control');
  const locks = {
    artifact: make('lock', null, null, 'lock:artifact'),
    sharedTemplate: make('lock', null, null, 'lock:shared-template'),
    serviceKey: make('lock', null, null, 'lock:service-key'),
  };
  const lockNames = new Map([[locks.artifact, 'artifact'], [locks.sharedTemplate, 'shared-template'],
    [locks.serviceKey, 'service-key']]);

  // The effect log, not the error code, is the independent oracle for writer retirement.
  function retire(writer) {
    if (writer.closed) return;
    writer.closed = true;
    writer.nativeClosed += 1;
    writer.parent.children -= 1;
  }
  const pathOf = (node) => {
    const names = [];
    for (let current = node; current; current = current.parent) names.unshift(current.name);
    return names.join('/');
  };
  const where = (method, args) => {
    const first = args[0];
    if (!(first instanceof Handle) || first.node === null) return null;
    const path = ['open_service_directory', 'begin_service_artifact_write'].includes(method)
      ? `${pathOf(first.node)}/${args[1]}` : pathOf(first.node);
    return path.replace(/gjc-first-install-daemon-[0-9a-f]{64}-[0-9a-f]{32}-application/, '<scratch>');
  };
  const label = (handle) => handle.label ?? `h${handle.id}`;
  const summary = (value) => {
    if (value instanceof Handle) return label(value);
    if (Buffer.isBuffer(value)) return { length: value.length };
    if (Array.isArray(value)) return value.map(summary);
    if (value !== null && typeof value === 'object') {
      return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, summary(item)]));
    }
    return value;
  };

  function live(handle, kinds, operation) {
    if (!(handle instanceof Handle) || handle.closed || !kinds.includes(handle.kind)) throw refusal('SERVICE_INVALID', operation);
    return handle;
  }
  function artifactLock(lock, operation) {
    if (lock !== locks.artifact) throw refusal('SERVICE_INVALID', operation);
  }
  const rootKindOf = (node) => { let current = node; while (current.parent) current = current.parent; return current.name; };
  const underScratch = (node) => { let current = node; while (current.parent?.parent) current = current.parent; return current.parent !== null && SCRATCH.test(current.name); };
  function sealedClosure(node) {
    return [...node.children.values()].every((child) => child.kind === 'file'
      ? ['service-release-file', 'service-release-executable'].includes(child.identity.profile)
      : child.identity.profile === 'service-release-directory' && sealedClosure(child));
  }

  const impl = {
    open_successor_artifact_root(operation, rootControl, kind) {
      if (rootControl !== control || !['staging', 'releases'].includes(kind)) throw refusal('SERVICE_INVALID', operation);
      const handle = make('root', roots[kind], control);
      control.children += 1;
      return { handle, rootBinding: { schemaVersion: 1, rootKind: kind, identity: structuredClone(roots[kind].identity) }, writes: 0 };
    },
    open_service_directory(operation, parent, name, access, expected, lock) {
      live(parent, ['root', 'directory'], operation);
      if (!['create-new', 'write-existing', 'read-existing'].includes(access) || typeof name !== 'string') throw refusal('SERVICE_INVALID', operation);
      if (rootKindOf(parent.node) !== 'staging' && access !== 'read-existing') throw refusal('SERVICE_INVALID', operation);
      if (parent.kind === 'root' && !SCRATCH.test(name)) throw refusal('SERVICE_INVALID', operation);
      if (lock !== null) artifactLock(lock, operation);
      if ((access === 'create-new') !== (expected === null) || (access !== 'read-existing' && lock === null)) throw refusal('SERVICE_INVALID', operation);
      const existing = parent.node.children.get(name);
      let node;
      let writes = 0;
      if (access === 'create-new') {
        if (existing) throw refusal('SERVICE_ALREADY_EXISTS', operation);
        node = new Node(name, 'directory', identity('service-staging-directory', 0o040700), parent.node);
        parent.node.children.set(name, node);
        writes = 1;
      } else {
        if (!existing || existing.kind !== 'directory' || JSON.stringify(existing.identity) !== JSON.stringify(expected)) {
          throw refusal('SERVICE_STALE', operation);
        }
        node = existing;
      }
      parent.children += 1;
      return { handle: make('directory', node, parent), identity: structuredClone(node.identity), writes };
    },
    list_service_directory(operation, directory, maximum, lock) {
      live(directory, ['root', 'directory'], operation);
      artifactLock(lock, operation);
      if (!Number.isSafeInteger(maximum) || maximum < 1 || maximum > 100001) throw refusal('SERVICE_INVALID', operation);
      const entries = [...directory.node.children.values()].sort((a, b) => Buffer.compare(Buffer.from(a.name), Buffer.from(b.name)))
        .map((child) => ({ name: child.name, identity: structuredClone(child.identity),
          ...(child.kind === 'file' ? { size: child.size } : {}) }));
      return { directoryIdentity: structuredClone(directory.node.identity), entries, writes: 0 };
    },
    begin_service_artifact_write(operation, parent, name, size, digest, lock) {
      live(parent, ['directory'], operation);
      artifactLock(lock, operation);
      if (!underScratch(parent.node) || parent.node.identity.profile !== 'service-staging-directory' ||
          typeof name !== 'string' || name.length === 0 || name.includes('/') || !Number.isSafeInteger(size) || size < 0 ||
          !/^[0-9a-f]{64}$/.test(digest)) throw refusal('SERVICE_INVALID', operation);
      if (parent.node.children.has(name)) throw refusal('SERVICE_ALREADY_EXISTS', operation);
      const node = new Node(name, 'file', identity('service-staging-file', 0o100440), parent.node);
      parent.node.children.set(name, node);
      parent.children += 1;
      const writer = make('writer', node, parent);
      Object.assign(writer, { limit: size, expected: digest, hash: createHash('sha256'), offset: 0, completed: false, poisoned: false });
      return { handle: writer, identity: structuredClone(node.identity), writes: 1 };
    },
    write_service_artifact_chunk(operation, writer, offset, bytes) {
      live(writer, ['writer'], operation);
      if (writer.completed || writer.poisoned || !Buffer.isBuffer(bytes) || bytes.length < 1 || bytes.length > CHUNK_MAX ||
          !Number.isSafeInteger(offset) || offset !== writer.offset || bytes.length > writer.limit - writer.offset) {
        throw refusal('SERVICE_STALE', operation);
      }
      writer.hash.update(bytes);
      writer.offset += bytes.length;
      return { nextOffset: writer.offset, writes: 1 };
    },
    finish_service_artifact_write(operation, writer, profile) {
      live(writer, ['writer'], operation);
      if (writer.completed || writer.poisoned || !['service-release-file', 'service-release-executable'].includes(profile)) {
        throw refusal('SERVICE_INVALID', operation);
      }
      const digest = writer.hash.digest('hex');
      if (writer.offset !== writer.limit || digest !== writer.expected) {
        writer.poisoned = true;
        retire(writer);
        throw refusal('SERVICE_STALE', operation);
      }
      Object.assign(writer.node, { size: writer.limit, sha256: digest,
        identity: { ...writer.node.identity, profile, mode: profile === 'service-release-executable' ? 0o100550 : 0o100440 } });
      writer.completed = true;
      retire(writer);
      return { facts: { kind: 'linux-file-v1', size: writer.limit, sha256: digest }, writes: 1 };
    },
    seal_service_directory(operation, directory, expected, lock) {
      live(directory, ['directory'], operation);
      artifactLock(lock, operation);
      const { node } = directory;
      if (!underScratch(node) || directory.children !== 0 || node.identity.profile !== 'service-staging-directory' ||
          JSON.stringify(node.identity) !== JSON.stringify(expected)) throw refusal('SERVICE_INVALID', operation);
      if (!sealedClosure(node)) throw refusal('SERVICE_STALE', operation, 0, true);
      node.identity = { ...node.identity, profile: 'service-release-directory', mode: 0o040550,
        securitySha256: sha256(`sealed:${node.identity.inode}`) };
      return { handle: directory, identity: structuredClone(node.identity), writes: 1 };
    },
    publish_service_directory_no_replace(operation, source, destination, name, expected, lock) {
      live(source, ['directory'], operation);
      live(destination, ['root'], operation);
      artifactLock(lock, operation);
      const { node } = source;
      if (!underScratch(node) || source.children !== 0 || node.identity.profile !== 'service-release-directory' ||
          destination.node !== roots.releases || !/^[0-9a-f]{64}$/.test(name) ||
          JSON.stringify(node.identity) !== JSON.stringify(expected) ||
          (sameVolume && node.identity.device !== roots.releases.identity.device)) throw refusal('SERVICE_INVALID', operation);
      if (!sealedClosure(node)) throw refusal('SERVICE_STALE', operation, 0, true);
      if (roots.releases.children.has(name)) throw refusal('SERVICE_ALREADY_EXISTS', operation);
      node.parent.children.delete(node.name);
      node.name = name;
      node.parent = roots.releases;
      roots.releases.children.set(name, node);
      source.parent.children -= 1;
      source.parent = destination;
      destination.children += 1;
      return { handle: source, identity: structuredClone(node.identity), writes: 1 };
    },
    close_service_handle(operation, handle) {
      if (!(handle instanceof Handle) || ['control', 'lock'].includes(handle.kind)) throw refusal('SERVICE_INVALID', operation);
      if (handle.closed) {
        badCloses += 1;
        throw refusal('SERVICE_INVALID', operation);
      }
      if (handle.children !== 0) throw refusal('SERVICE_PENDING', operation);
      handle.closed = true;
      if (handle.parent) handle.parent.children -= 1;
      return undefined;
    },
  };

  const native = {};
  for (const method of ARTIFACT_NATIVE_METHODS) {
    native[method] = (...args) => {
      const n = (counts.get(method) ?? 0) + 1;
      counts.set(method, n);
      const created = handles;
      const writer = method === 'finish_service_artifact_write' && args[0] instanceof Handle
        ? args[0] : null;
      const nativeClosedAtEntry = writer?.nativeClosed ?? 0;
      const writerConsumedThisCall = () => writer?.kind === 'writer' &&
        writer.nativeClosed > nativeClosedAtEntry;
      const settlement = method === 'finish_service_artifact_write' ? { writerConsumed: false } : null;
      const entry = { seq: log.length + 1, method, n, at: where(method, args), args: args.map(summary), result: null, error: null, writes: 0 };
      log.push(entry);
      const run = (when) => {
        for (const hook of hooks) if (hook.method === method && hook.nth === n && hook.when === when) hook.run(entry, args);
      };
      try {
        run('before');
        // close_service_handle is one of the three methods that need no held locks.
        if (held.size !== 3 && method !== 'close_service_handle') throw refusal('SERVICE_INVALID', method);
        let result = Reflect.apply(impl[method], undefined, [method, ...args]);
        if (settlement) {
          settlement.writerConsumed = writerConsumedThisCall();
          entry.writerConsumed = settlement.writerConsumed;
        }
        entry.result = summary(result);
        entry.writes = result?.writes ?? 0;
        totalWrites += entry.writes;
        try {
          run('after');
        } catch (error) {
          // The effect happened and native cleans up a handle it never returned.
          if (result?.handle instanceof Handle && result.handle.id > created) retire(result.handle);
          // The failure reports the writes the effect caused.
          if (error?.writes === undefined) Object.assign(error, { writes: entry.writes });
          entry.error = error.code ?? 'ERROR';
          throw error;
        }
        const tamper = tampers.find((item) => item.method === method && item.nth === n);
        return tamper ? tamper.change(result) : result;
      } catch (error) {
        entry.error ??= error?.code ?? 'ERROR';
        if (settlement) {
          settlement.writerConsumed = writerConsumedThisCall();
          entry.writerConsumed = settlement.writerConsumed;
          Object.defineProperty(error, 'writerConsumed', {
            value: settlement.writerConsumed, configurable: true,
          });
        }
        if (entry.result === null) {
          entry.writes = error?.writes ?? 0;
          totalWrites += entry.writes;
        }
        throw error;
      }
    };
  }

  const walk = (node, prefix, into) => {
    for (const child of [...node.children.values()].sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const path = prefix === '' ? child.name : `${prefix}/${child.name}`;
      into[path] = child.kind === 'file'
        ? { kind: 'file', profile: child.identity.profile, size: child.size, sha256: child.sha256 }
        : { kind: 'directory', profile: child.identity.profile, inode: child.identity.inode };
      if (child.kind === 'directory') walk(child, path, into);
    }
    return into;
  };

  return {
    native, control, locks, log,
    session: { control, locks },
    writes: () => totalWrites,
    badCloses: () => badCloses,
    calls: (method) => log.filter((entry) => entry.method === method),
    handles: () => all.filter((handle) => ['root', 'directory', 'writer'].includes(handle.kind)),
    snapshot: (kind) => walk(roots[kind], '', {}),
    releaseIdentity: (name) => structuredClone(roots.releases.children.get(name)?.identity ?? null),
    rootIdentity: (kind) => structuredClone(roots[kind].identity),
    dropLock: (name) => held.delete(name),
    // Handles opened through this surface, with every close that reached them.
    closeCount: (handle) => log.filter((entry) => entry.method === 'close_service_handle' &&
      entry.args[0] === label(handle)).length + handle.nativeClosed,
    seedRelease(name) {
      roots.releases.children.set(name, new Node(name, 'directory', identity('service-release-directory', 0o040550, releasesDevice), roots.releases));
    },
    seedScratch(name) {
      roots.staging.children.set(name, new Node(name, 'directory', identity('service-staging-directory', 0o040700), roots.staging));
    },
    // Run `run(entry)` just before ('before') or just after ('after') the nth call of `method`.
    on(method, nth, run, when = 'before') {
      hooks.push({ method, nth, run, when });
    },
    // Return what `change(result)` makes of the real result of the nth call; the effect still happens.
    tamper(method, nth, change) {
      tampers.push({ method, nth, change });
    },
    // Fail the nth call of `method`: before the effect by default, after it with `after: true`.
    // A finish with writerConsumed=true retires the handle independently of its error code.
    fail(method, nth, { code = 'SERVICE_IO_FAILED', writes, ambiguous = false, after = false,
      writerConsumed = undefined } = {}) {
      hooks.push({ method, nth, when: after ? 'after' : 'before',
        run: (entry, args) => {
          if (method === 'finish_service_artifact_write' && writerConsumed === true && args[0] instanceof Handle) {
            retire(args[0]);
          }
          throw refusal(code, method, writes ?? (after ? entry.writes : 0), ambiguous, writerConsumed);
        } });
    },
  };
}
