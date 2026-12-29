// In-memory model of the protected service store's native layer, shared by the
// store tests and the joined lifecycle tests. It is not filesystem, lock, ACL or
// durability evidence. Signed manifests belong to a fixture installation only.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { Header } from 'tar';
import { canonicalJson, canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import {
  buildApplicationDeploymentManifest, buildBundleInventory, buildDeploymentCompatibility,
} from '@gjc-remote/shared/deployment-envelope';
import { SERVICE_STORE_NAMESPACES } from '@gjc-remote/shared/service-lifecycle-envelope';

export const SHAWL_FIXTURE_BYTES = Buffer.alloc(100, 0x6);

export const hash = (character = 'a') => character.repeat(64);
export const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
export const linuxRoles = Object.freeze({
  management: Object.freeze({ kind: 'uid', value: 'uid:1000' }),
  bot: Object.freeze({ kind: 'uid', value: 'uid:1001' }),
  recovery: Object.freeze({ kind: 'uid', value: 'uid:1002' }),
  daemon: Object.freeze({ kind: 'uid', value: 'uid:1003' }),
  system: Object.freeze({ kind: 'uid', value: 'uid:0' }),
});
export const windowsRoles = Object.freeze({
  management: Object.freeze({ kind: 'sid', value: 'S-1-5-21-1' }),
  bot: Object.freeze({ kind: 'sid', value: 'S-1-5-21-2' }),
  recovery: Object.freeze({ kind: 'sid', value: 'S-1-5-21-3' }),
  daemon: Object.freeze({ kind: 'sid', value: 'S-1-5-21-4' }),
  system: Object.freeze({ kind: 'sid', value: 'S-1-5-18' }),
});
export const linuxBotConfiguration = Object.freeze({
  runtimePath: '/usr/bin/node',
  workingDirectory: '/srv/gjc-remote-bot',
  homeDirectory: '/var/lib/gjc-bot',
  logDirectory: '/var/log/gjc-remote-bot',
  channelsConfig: '/etc/gjc-remote/channels.json',
  expectedHostSetFingerprint: hash('8'),
  expectedHostCount: 2,
});

export function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

export function same(left, right) {
  return canonicalJson(left) === canonicalJson(right);
}

export function nativeError(code, operation, writes = 0, ambiguous = false) {
  const error = new Error(code);
  Object.assign(error, { code, operation, writes, ambiguous });
  return error;
}

export class FakeServiceNative {
  constructor(platform = 'linux') {
    this.platform = platform;
    this.roots = new Map();
    this.locks = new Map();
    this.heldLocks = [];
    this.identityCounter = 0;
    this.factCounter = 0;
    this.calls = [];
    this.ownedHandles = [];
    this.closeAttempts = [];
    this.totalWrites = 0;
    this.publishOccurrences = new Map();
    this.publishFault = null;
    this.publishCollision = null;
    this.artifactWriteFault = null;
    this.rootCreateFaults = new Map();
    this.unregisteredRootParents = new Set();
    this.artifactRemoveFault = null;
    this.recordRemoveFault = null;
    this.closeFailure = null;
    this.artifactReaderReceiptFault = null;
    this.activeArtifactReaders = 0;
    this.directoryFault = null;
    this.locationIntentFault = null;
    this.locationResultFault = null;
    this.sharedTemplateBytes = Buffer.from('daemon-template');
    this.facade = Object.freeze({
      open_service_root: this.open_service_root.bind(this),
      open_service_directory: this.open_service_directory.bind(this),
      acquire_service_lock: this.acquire_service_lock.bind(this),
      close_service_handle: this.close_service_handle.bind(this),
      read_service_file: this.read_service_file.bind(this),
      publish_service_file_atomic: this.publish_service_file_atomic.bind(this),
      remove_service_object_exact: this.remove_service_object_exact.bind(this),
      list_service_directory: this.list_service_directory.bind(this),
      publish_service_directory_no_replace: this.publish_service_directory_no_replace.bind(this),
      begin_service_artifact_write: this.begin_service_artifact_write.bind(this),
      write_service_artifact_chunk: this.write_service_artifact_chunk.bind(this),
      finish_service_artifact_write: this.finish_service_artifact_write.bind(this),
      open_service_artifact_reader: this.open_service_artifact_reader.bind(this),
      read_service_artifact_chunk: this.read_service_artifact_chunk.bind(this),
      remove_service_artifact_file_exact: this.remove_service_artifact_file_exact.bind(this),
      seal_service_directory: this.seal_service_directory.bind(this),
      open_service_artifact_source: this.open_service_artifact_source.bind(this),
      plan_service_artifact_location: this.plan_service_artifact_location.bind(this),
      resolve_service_artifact_location: this.resolve_service_artifact_location.bind(this),
      open_linux_service_scope: this.open_linux_service_scope.bind(this),
      read_linux_service_object: this.read_linux_service_object.bind(this),
    });
  }

  open_linux_service_scope(serviceKey, access) {
    if (arguments.length !== 2 || access !== 'read-existing' || serviceKey !== null) throw nativeError('SERVICE_INVALID', 'open_linux_service_scope');
    return { handle: this.handle('linux-scope', { bytes: Buffer.from(this.sharedTemplateBytes) }), writes: 0 };
  }

  read_linux_service_object(scope, objectKind) {
    if (arguments.length !== 2 || scope?.kind !== 'linux-scope' || objectKind !== 'daemon-template') throw nativeError('SERVICE_INVALID', 'read_linux_service_object');
    const bytes = Buffer.from(scope.node.bytes);
    return { snapshot: { objectKind, state: 'file', bytes,
      facts: { ...this.facts(this.identity('service-control-file'), bytes), owner: 'uid:0', mode: 0o100644 } }, writes: 0 };
  }

  identity(profile) {
    this.identityCounter += 1;
    if (this.platform === 'win32') {
      return {
        profile,
        kind: 'win32-service-object-v1',
        // All managed roots of one host are on one volume; the file ID differs.
        volumeSerial: '1'.padStart(16, '0'),
        fileId: this.identityCounter.toString(16).padStart(32, '0'),
        attributes: profile.endsWith('directory') ? 16 : 128,
        owner: windowsRoles.management.value,
        securitySha256: sha256(Buffer.from(`security:${profile}:${this.identityCounter}`)),
      };
    }
    const artifactMode = {
      'service-staging-directory': 0o40750,
      'service-release-directory': 0o40750,
      'service-staging-file': 0o100640,
      'service-release-file': 0o100440,
      'service-release-executable': 0o100550,
    }[profile];
    return {
      profile,
      kind: 'linux-service-object-v1',
      device: '1',
      inode: String(this.identityCounter),
      mode: artifactMode ?? (profile.endsWith('directory') ? 16832 : 33152),
      owner: artifactMode === undefined ? linuxRoles.management.value : linuxRoles.system.value,
      securitySha256: sha256(Buffer.from(`security:${profile}:${this.identityCounter}`)),
    };
  }

  directory(profile, rootKind, name) {
    return { type: 'directory', profile, rootKind, name, identity: this.identity(profile), entries: new Map() };
  }

  file(bytes, profile = 'service-control-file') {
    const identity = this.identity(profile);
    const data = Buffer.from(bytes);
    return {
      type: 'file',
      profile,
      identity,
      bytes: data,
      facts: this.facts(identity, data),
    };
  }

  facts(identity, bytes) {
    this.factCounter += 1;
    if (this.platform === 'win32') {
      return {
        kind: 'win32-file-v1',
        volumeSerial: identity.volumeSerial,
        fileId: identity.fileId,
        size: bytes.length,
        sha256: sha256(bytes),
        attributes: identity.attributes,
        owner: identity.owner,
        securitySha256: identity.securitySha256,
      };
    }
    return {
      kind: 'linux-file-v1',
      device: identity.device,
      inode: identity.inode,
      size: bytes.length,
      sha256: sha256(bytes),
      mode: identity.mode,
      owner: identity.owner,
      securitySha256: identity.securitySha256,
    };
  }

  makeRoot(rootKind) {
    const profile = rootKind === 'staging' ? 'service-staging-directory' :
      rootKind === 'control' ? 'service-control-directory' : 'service-release-directory';
    const node = this.directory(profile, rootKind, rootKind);
    if (rootKind === 'control') {
      for (const name of SERVICE_STORE_NAMESPACES) {
        node.entries.set(name, this.directory('service-control-directory', rootKind, name));
      }
    }
    const binding = {
      schemaVersion: 1,
      rootKind,
      rootPath: this.platform === 'win32'
        ? rootKind === 'shawl'
          ? 'C:\\gjc-remote\\supervisors\\shawl'
          : `C:\\gjc-remote\\${rootKind === 'control' ? 'service-control' : rootKind}`
        : rootKind === 'control'
          ? '/var/lib/gjc-remote/service-control'
          : `/opt/gjc-remote/${rootKind === 'staging' ? '.staging' : 'releases'}`,
      rootNonce: sha256(Buffer.from(`nonce:${rootKind}`)).slice(0, 32),
      rolesFingerprint: hash('b'),
      identity: clone(node.identity),
      directoryIdentities: rootKind === 'control'
        ? Object.fromEntries([...node.entries].map(([name, child]) => [name, clone(child.identity)]))
        : {},
      bindingFingerprint: sha256(Buffer.from(`binding:${rootKind}:${node.identity.securitySha256}`)),
    };
    const root = { node, binding };
    this.roots.set(rootKind, root);
    return root;
  }

  handle(kind, node, parent = null, extra = {}) {
    const handle = { kind, node, parent, children: 0, closed: false, ...extra };
    if (parent) parent.children += 1;
    this.ownedHandles.push(handle);
    return handle;
  }

  recordWrite(count) {
    this.totalWrites += count;
    return count;
  }

  open_service_root(rootKind, access) {
    if (arguments.length !== 2) throw nativeError('SERVICE_INVALID', 'open_service_root');
    this.calls.push(`root:${rootKind}:${access}`);
    let root = this.roots.get(rootKind);
    if (access === 'create-new') {
      const fault = this.rootCreateFaults.get(rootKind);
      if (fault) {
        this.rootCreateFaults.delete(rootKind);
        this.recordWrite(fault.writes);
        throw nativeError(
          fault.code,
          'open_service_root',
          fault.writes,
          fault.ambiguous,
        );
      }
      if (root) throw nativeError('SERVICE_ALREADY_EXISTS', 'open_service_root');
      this.unregisteredRootParents.delete(rootKind);
      root = this.makeRoot(rootKind);
      const writes = this.recordWrite(rootKind === 'control' ? 9 : 2);
      return { handle: this.handle('root', root.node), rootBinding: clone(root.binding), writes };
    }
    if (!root && this.unregisteredRootParents.has(rootKind)) {
      throw nativeError(
        'SERVICE_MANUAL_CLEANUP',
        'open_service_root',
        0,
        true,
      );
    }
    if (!root) return null;
    return { handle: this.handle('root', root.node), rootBinding: clone(root.binding), writes: 0 };
  }

  open_service_directory(parent, name, access, expectedIdentity, lock) {
    if (arguments.length !== 5) throw nativeError('SERVICE_INVALID', 'open_service_directory');
    this.assertHandle(parent);
    this.calls.push(`directory:${name}:${access}`);
    let node = parent.node.entries.get(name);
    let writes = 0;
    if (access === 'create-new') {
      if (node) throw nativeError('SERVICE_ALREADY_EXISTS', 'open_service_directory');
      if (expectedIdentity !== null || !lock || !lock.exclusive) throw nativeError('SERVICE_INVALID', 'open_service_directory');
      if (this.directoryFault?.name === name && this.directoryFault.when === 'before') {
        this.directoryFault = null;
        throw nativeError('SERVICE_IO_FAILED', 'open_service_directory');
      }
      const profile = parent.node.rootKind === 'staging' ? 'service-staging-directory' :
        parent.node.rootKind === 'control' ? 'service-control-directory' : 'service-release-directory';
      node = this.directory(profile, parent.node.rootKind, name);
      parent.node.entries.set(name, node);
      writes = this.recordWrite(1);
      if (this.directoryFault?.name === name && this.directoryFault.when === 'after') {
        this.directoryFault = null;
        throw nativeError('SERVICE_MANUAL_CLEANUP', 'open_service_directory', writes, true);
      }
    } else {
      if (!node || node.type !== 'directory' || !same(node.identity, expectedIdentity)) {
        throw nativeError('SERVICE_STALE', 'open_service_directory');
      }
    }
    return { handle: this.handle('directory', node, parent), identity: clone(node.identity), writes };
  }

  lockKey(scope, serviceKey) {
    return `${scope}:${serviceKey ?? ''}`;
  }

  acquire_service_lock(root, scope, serviceKey, mode) {
    if (arguments.length !== 4) throw nativeError('SERVICE_INVALID', 'acquire_service_lock');
    this.assertHandle(root);
    const rank = scope === 'artifact' ? 1 : scope === 'shared-template' ? 2 : 3;
    const previous = this.heldLocks.at(-1);
    if (previous && (previous.rank > rank || (previous.rank === rank && !(rank === 3 && previous.serviceKey < serviceKey)))) {
      throw nativeError('SERVICE_INVALID', 'acquire_service_lock');
    }
    const key = this.lockKey(scope, serviceKey);
    let identity = this.locks.get(key);
    let writes = 0;
    if (!identity) {
      if (mode === 'shared-existing') throw nativeError('SERVICE_PENDING', 'acquire_service_lock');
      identity = this.identity('service-control-file');
      this.locks.set(key, identity);
      writes = this.recordWrite(2);
    }
    if (this.heldLocks.some((held) => held.key === key && (mode === 'exclusive' || held.exclusive))) {
      throw nativeError('SERVICE_PENDING', 'acquire_service_lock');
    }
    const handle = this.handle('lock', { name: key }, root, {
      key,
      rank,
      scope,
      serviceKey,
      exclusive: mode === 'exclusive',
      identity,
    });
    this.heldLocks.push(handle);
    this.calls.push(`lock:${scope}:${serviceKey ?? 'global'}:${mode}`);
    return { handle, identity: clone(identity), writes };
  }

  close_service_handle(handle) {
    if (arguments.length !== 1) throw nativeError('SERVICE_INVALID', 'close_service_handle');
    if (!handle || typeof handle !== 'object') throw nativeError('SERVICE_INVALID', 'close_service_handle');
    this.closeAttempts.push(handle);
    if (handle.closed) return undefined;
    if (handle.children !== 0 || (handle.kind === 'lock' && this.heldLocks.at(-1) !== handle)) {
      throw nativeError('SERVICE_PENDING', 'close_service_handle');
    }
    const closeName = handle.name ?? handle.node?.name;
    if (this.closeFailure !== null && this.closeFailure.name === closeName &&
        this.closeFailure.remaining > 0) {
      this.closeFailure.remaining -= 1;
      throw nativeError(
        'SERVICE_IO_FAILED',
        'close_service_handle',
        0,
        true,
      );
    }
    if (handle.kind === 'lock') this.heldLocks.pop();
    if (handle.kind === 'artifact-reader') {
      this.activeArtifactReaders -= 1;
    }
    if (handle.parent) handle.parent.children -= 1;
    handle.closed = true;
    this.calls.push(`close:${handle.kind}:${handle.scope ?? handle.node.name}`);
    return undefined;
  }

  read_service_file(parent, name, maxBytes) {
    if (arguments.length !== 3) throw nativeError('SERVICE_INVALID', 'read_service_file');
    this.assertHandle(parent);
    const node = parent.node.entries.get(name);
    this.calls.push(`read:${parent.node.name}/${name}`);
    if (!node) return null;
    if (node.type !== 'file' || node.bytes.length > maxBytes) throw nativeError('SERVICE_STALE', 'read_service_file', 0, true);
    return { bytes: Buffer.from(node.bytes), facts: clone(node.facts), writes: 0 };
  }

  publish_service_file_atomic(parent, name, bytes, expected, lock) {
    if (arguments.length !== 5) throw nativeError('SERVICE_INVALID', 'publish_service_file_atomic');
    this.assertHandle(parent);
    this.assertHandle(lock);
    const occurrence = (this.publishOccurrences.get(name) ?? 0) + 1;
    this.publishOccurrences.set(name, occurrence);
    if (this.publishFault?.name === name && this.publishFault.occurrence === occurrence && this.publishFault.when === 'before') {
      this.publishFault = null;
      throw nativeError('SERVICE_IO_FAILED', 'publish_service_file_atomic', 0, false);
    }
    if (this.publishCollision?.name === name) {
      const collision = this.publishCollision;
      this.publishCollision = null;
      parent.node.entries.set(
        name,
        this.file(collision.bytes === null ? bytes : collision.bytes),
      );
    }
    const prior = parent.node.entries.get(name);
    if (expected === null) {
      if (prior) throw nativeError('SERVICE_ALREADY_EXISTS', 'publish_service_file_atomic');
    } else if (!prior || prior.type !== 'file' || !same(prior.facts, expected.facts) || !prior.bytes.equals(expected.bytes)) {
      throw nativeError('SERVICE_STALE', 'publish_service_file_atomic');
    }
    const file = this.file(
      bytes,
      parent.node.rootKind === 'staging'
        ? 'service-staging-file'
        : 'service-control-file',
    );
    parent.node.entries.set(name, file);
    const writes = this.recordWrite(2);
    this.calls.push(`publish:${parent.node.name}/${name}`);
    if (this.publishFault?.name === name && this.publishFault.occurrence === occurrence && this.publishFault.when === 'after') {
      this.publishFault = null;
      throw nativeError('SERVICE_MANUAL_CLEANUP', 'publish_service_file_atomic', writes, true);
    }
    return { facts: clone(file.facts), writes };
  }

  remove_service_object_exact(parent, name, expected, lock) {
    if (arguments.length !== 4) throw nativeError('SERVICE_INVALID', 'remove_service_object_exact');
    this.assertHandle(parent);
    this.assertHandle(lock);
    const prior = parent.node.entries.get(name);
    const directoryRemoval = expected !== null &&
      typeof expected === 'object' &&
      Object.keys(expected).length === 1 &&
      Object.hasOwn(expected, 'identity');
    if (directoryRemoval) {
      if (!prior || prior.type !== 'directory' ||
          prior.entries.size !== 0 ||
          !same(prior.identity, expected.identity)) {
        throw nativeError('SERVICE_STALE', 'remove_service_object_exact');
      }
    } else if (!prior || prior.type !== 'file' ||
        !same(prior.facts, expected.facts) ||
        !prior.bytes.equals(expected.bytes)) {
      throw nativeError('SERVICE_STALE', 'remove_service_object_exact');
    }
    if (!directoryRemoval &&
        this.recordRemoveFault?.name === name &&
        this.recordRemoveFault.when === 'before') {
      this.recordRemoveFault = null;
      throw nativeError('SERVICE_IO_FAILED', 'remove_service_object_exact');
    }
    parent.node.entries.delete(name);
    const writes = this.recordWrite(2);
    this.calls.push(`remove:${parent.node.name}/${name}`);
    if (directoryRemoval &&
        this.artifactRemoveFault?.kind === 'directory' &&
        this.artifactRemoveFault.name === name) {
      this.artifactRemoveFault = null;
      throw nativeError(
        'SERVICE_MANUAL_CLEANUP',
        'remove_service_object_exact',
        writes,
        true,
      );
    }
    if (!directoryRemoval &&
        this.recordRemoveFault?.name === name &&
        this.recordRemoveFault.when === 'after') {
      this.recordRemoveFault = null;
      throw nativeError(
        'SERVICE_MANUAL_CLEANUP',
        'remove_service_object_exact',
        writes,
        true,
      );
    }
    return { removed: true, writes };
  }

  // Size and times. The content stands in for the times, which every ordinary write changes.
  // A test sets `touched` for changed times alone, or `state` for times that were kept.
  fileState(node) {
    return node.state ?? `${node.identity.inode}:${node.facts.size}:${node.touched ?? 0}:${node.facts.sha256}`;
  }

  list_service_directory(directory, maxEntries, lock) {
    if (arguments.length !== 3) throw nativeError('SERVICE_INVALID', 'list_service_directory');
    this.assertHandle(directory);
    this.assertHandle(lock);
    const entries = [...directory.node.entries]
      .sort(([left], [right]) => Buffer.compare(Buffer.from(left), Buffer.from(right)))
      .map(([name, node]) => {
        const stated = this.platform === 'linux' && directory.node.rootKind === 'control' && node.type === 'file';
        const state = stated ? this.fileState(node) : undefined;
        return { name, identity: clone(node.identity), ...(state === undefined ? {} : { state }) };
      });
    if (entries.length > maxEntries) throw nativeError('SERVICE_STALE', 'list_service_directory', 0, true);
    return { directoryIdentity: clone(directory.node.identity), entries, writes: 0 };
  }

  publish_service_directory_no_replace(source, destination, name, identity, artifactLock) {
    if (arguments.length !== 5) throw nativeError('SERVICE_INVALID', 'publish_service_directory_no_replace');
    this.assertHandle(source);
    this.assertHandle(destination);
    this.assertHandle(artifactLock);
    if (source.kind !== 'directory' || source.node.rootKind !== 'staging' ||
        source.node.profile !== 'service-release-directory' || source.children !== 0 ||
        !same(source.node.identity, identity) || destination.node.entries.has(name) ||
        artifactLock.scope !== 'artifact' || !artifactLock.exclusive) {
      throw nativeError('SERVICE_INVALID', 'publish_service_directory_no_replace');
    }
    source.parent.node.entries.delete(source.node.name);
    source.parent.children -= 1;
    destination.node.entries.set(name, source.node);
    source.parent = destination;
    destination.children += 1;
    source.node.name = name;
    source.node.rootKind = destination.node.rootKind;
    const writes = this.recordWrite(1);
    this.calls.push(`artifact-publish:${name}`);
    return { handle: source, identity: clone(source.node.identity), writes };
  }

  begin_service_artifact_write(parent, name, expectedSize, expectedSha256, lock) {
    if (this.artifactWriteFault !== null) {
      const fault = this.artifactWriteFault;
      this.artifactWriteFault = null;
      this.recordWrite(fault.writes);
      throw nativeError(
        fault.code,
        'begin_service_artifact_write',
        fault.writes,
        fault.ambiguous,
      );
    }
    if (arguments.length !== 5) {
      throw nativeError('SERVICE_INVALID', 'begin_service_artifact_write');
    }
    this.assertHandle(parent);
    this.assertHandle(lock);
    if (parent.node.rootKind !== 'staging' ||
        !Number.isSafeInteger(expectedSize) || expectedSize < 0 ||
        !/^[0-9a-f]{64}$/.test(expectedSha256)) {
      throw nativeError('SERVICE_INVALID', 'begin_service_artifact_write');
    }
    if (parent.node.entries.has(name)) {
      throw nativeError('SERVICE_ALREADY_EXISTS', 'begin_service_artifact_write');
    }
    const node = this.file(Buffer.alloc(0), 'service-staging-file');
    node.name = name;
    parent.node.entries.set(name, node);
    const writes = this.recordWrite(1);
    const handle = this.handle('artifact-writer', node, parent, {
      name,
      expectedSize,
      expectedSha256,
      offset: 0,
      completed: false,
    });
    this.calls.push(`artifact-begin:${parent.node.name}/${name}`);
    return { handle, identity: clone(node.identity), writes };
  }

  write_service_artifact_chunk(writer, expectedOffset, bytes) {
    if (arguments.length !== 3) {
      throw nativeError('SERVICE_INVALID', 'write_service_artifact_chunk');
    }
    this.assertHandle(writer);
    if (writer.kind !== 'artifact-writer' || writer.completed ||
        writer.offset !== expectedOffset) {
      throw nativeError('SERVICE_STALE', 'write_service_artifact_chunk');
    }
    const chunk = Buffer.from(bytes);
    writer.node.bytes = Buffer.concat([writer.node.bytes, chunk]);
    writer.offset += chunk.length;
    writer.node.facts = this.facts(writer.node.identity, writer.node.bytes);
    const writes = this.recordWrite(1);
    return { nextOffset: writer.offset, writes };
  }

  finish_service_artifact_write(writer, profile) {
    if (arguments.length !== 2) {
      throw nativeError('SERVICE_INVALID', 'finish_service_artifact_write');
    }
    this.assertHandle(writer);
    if (writer.kind !== 'artifact-writer' || writer.completed) {
      throw nativeError('SERVICE_INVALID', 'finish_service_artifact_write');
    }
    const node = writer.node;
    const digest = sha256(node.bytes);
    if (node.bytes.length !== writer.expectedSize ||
        digest !== writer.expectedSha256) {
      if (writer.parent) writer.parent.children -= 1;
      writer.closed = true;
      throw nativeError('SERVICE_STALE', 'finish_service_artifact_write');
    }
    let writes = 0;
    if (node.profile !== profile) {
      node.profile = profile;
      node.identity = this.identity(profile, node.identity);
      writes = this.recordWrite(1);
    }
    node.facts = this.facts(node.identity, node.bytes);
    writer.completed = true;
    if (writer.parent) writer.parent.children -= 1;
    writer.closed = true;
    this.calls.push(`artifact-finish:${writer.name}`);
    return { facts: clone(node.facts), writes };
  }

  open_service_artifact_reader(parent, name, maximum, expected, lock) {
    if (arguments.length !== 5) {
      throw nativeError('SERVICE_INVALID', 'open_service_artifact_reader');
    }
    this.assertHandle(parent);
    this.assertHandle(lock);
    const node = parent.node.entries.get(name);
    if (!node) {
      if (expected !== null) {
        throw nativeError('SERVICE_STALE', 'open_service_artifact_reader');
      }
      return null;
    }
    if (node.type !== 'file' || node.facts.size > maximum ||
        (expected !== null && !same(node.facts, expected))) {
      throw nativeError('SERVICE_STALE', 'open_service_artifact_reader');
    }
    const handle = this.handle('artifact-reader', node, parent, {
        offset: 0,
        name,
      });
    this.activeArtifactReaders += 1;
    const facts = clone(node.facts);
    if (this.artifactReaderReceiptFault === name) {
      this.artifactReaderReceiptFault = null;
      facts.sha256 = 'invalid';
    }
    return {
      handle,
      facts,
      writes: 0,
    };
  }

  read_service_artifact_chunk(reader, expectedOffset, maximum) {
    if (arguments.length !== 3) {
      throw nativeError('SERVICE_INVALID', 'read_service_artifact_chunk');
    }
    this.assertHandle(reader);
    if (reader.kind !== 'artifact-reader' ||
        reader.offset !== expectedOffset) {
      throw nativeError('SERVICE_STALE', 'read_service_artifact_chunk');
    }
    const end = Math.min(reader.node.bytes.length, reader.offset + maximum);
    const bytes = reader.node.bytes.subarray(reader.offset, end);
    reader.offset = end;
    return {
      bytes: Buffer.from(bytes),
      nextOffset: reader.offset,
      eof: reader.offset === reader.node.bytes.length,
      writes: 0,
    };
  }

  remove_service_artifact_file_exact(parent, name, expected, lock) {
    if (arguments.length !== 4) {
      throw nativeError(
        'SERVICE_INVALID',
        'remove_service_artifact_file_exact',
      );
    }
    this.assertHandle(parent);
    this.assertHandle(lock);
    const node = parent.node.entries.get(name);
    if (!node || node.type !== 'file' || !same(node.facts, expected)) {
      throw nativeError(
        'SERVICE_STALE',
        'remove_service_artifact_file_exact',
      );
    }
    parent.node.entries.delete(name);
    const writes = this.recordWrite(2);
    this.calls.push(`artifact-remove:${parent.node.name}/${name}`);
    if (this.artifactRemoveFault?.kind === 'file' &&
        this.artifactRemoveFault.name === name) {
      this.artifactRemoveFault = null;
      throw nativeError(
        'SERVICE_MANUAL_CLEANUP',
        'remove_service_artifact_file_exact',
        writes,
        true,
      );
    }
    return { removed: true, writes };
  }

  seal_service_directory(directory, expectedIdentity, artifactLock) {
    if (arguments.length !== 3) throw nativeError('SERVICE_INVALID', 'seal_service_directory');
    this.assertHandle(directory);
    this.assertHandle(artifactLock);
    if (directory.kind !== 'directory' || directory.node.rootKind !== 'staging' ||
        directory.node.profile !== 'service-staging-directory' || directory.children !== 0 ||
        !directory.parent || !same(directory.node.identity, expectedIdentity) ||
        artifactLock.scope !== 'artifact' || !artifactLock.exclusive) {
      throw nativeError('SERVICE_INVALID', 'seal_service_directory');
    }
    // Match the native bottom-up seal contract: descendants must already be
    // sealed, and no live child wrapper may remain. This changes only ACL
    // evidence/profile on the existing directory, never its object identity.
    let files = 0;
    const pending = [...directory.node.entries.values()];
    while (pending.length !== 0) {
      const node = pending.pop();
      if (node.type === 'directory' && node.profile === 'service-release-directory') {
        pending.push(...node.entries.values());
      } else if (node.type === 'file' &&
          ['service-release-file', 'service-release-executable'].includes(node.profile) &&
          node.facts.size === node.bytes.length && node.facts.sha256 === sha256(node.bytes)) {
        files += 1;
      } else {
        throw nativeError('SERVICE_STALE', 'seal_service_directory', 0, true);
      }
    }
    if (files === 0) throw nativeError('SERVICE_STALE', 'seal_service_directory', 0, true);
    directory.node.profile = 'service-release-directory';
    directory.node.identity = { ...directory.node.identity,
      profile: directory.node.profile,
      securitySha256: sha256(Buffer.from(`sealed:${directory.node.identity.securitySha256}`)),
    };
    this.calls.push(`artifact-seal:${directory.node.name}`);
    return { handle: directory, identity: clone(directory.node.identity), writes: this.recordWrite(1) };
  }

  open_service_artifact_source() {
    throw nativeError('SERVICE_INVALID', 'open_service_artifact_source');
  }

  plan_service_artifact_location(rootKind, artifactFingerprint, relativePath) {
    if (arguments.length !== 3) {
      throw nativeError('SERVICE_INVALID', 'plan_service_artifact_location');
    }
    if (this.platform === 'linux' && rootKind !== 'releases') {
      throw nativeError('SERVICE_UNSUPPORTED', 'plan_service_artifact_location');
    }
    const components = relativePath.split('/');
    if (!['releases', 'shawl'].includes(rootKind) ||
        !/^[0-9a-f]{64}$/.test(artifactFingerprint) ||
        components.length === 0 || components.some((part) =>
          part.length === 0 || part === '.' || part === '..' || /[\\:\0]/.test(part))) {
      throw nativeError('SERVICE_INVALID', 'plan_service_artifact_location');
    }
    const root = this.roots.get(rootKind) ?? null;
    const absoluteRoot = root?.binding.rootPath ?? (this.platform === 'linux'
      ? '/opt/gjc-remote/releases'
      : rootKind === 'shawl'
        ? 'C:\\gjc-remote\\supervisors\\shawl'
        : 'C:\\gjc-remote\\releases');
    let existingDirectoryIdentity = root?.node.identity ?? null;
    let missingSegments = [artifactFingerprint, ...components];
    let current = root?.node ?? null;
    if (current !== null) {
      const pathComponents = [artifactFingerprint, ...components];
      for (let index = 0; index < pathComponents.length - 1; index += 1) {
        const child = current.entries.get(pathComponents[index]);
        if (!child) {
          missingSegments = pathComponents.slice(index);
          existingDirectoryIdentity = current.identity;
          break;
        }
        if (child.type !== 'directory') {
          throw nativeError('SERVICE_STALE', 'plan_service_artifact_location');
        }
        current = child;
        existingDirectoryIdentity = current.identity;
        missingSegments = [];
      }
      if (missingSegments.length === 0) {
        const target = current.entries.get(pathComponents.at(-1));
        if (target) {
          throw nativeError('SERVICE_PENDING', 'plan_service_artifact_location', 0, true);
        }
        missingSegments = [pathComponents.at(-1)];
      }
    }
    const anchorIdentityFingerprint = sha256(Buffer.from(
      JSON.stringify(existingDirectoryIdentity ?? { rootKind, absoluteRoot }),
    ));
    const separator = this.platform === 'win32' ? '\\' : '/';
    const absolutePath = `${absoluteRoot.replace(/[\\/]$/, '')}${separator}${artifactFingerprint}${separator}${components.join(separator)}`;
    const intent = {
      schemaVersion: 1,
      rootKind,
      artifactFingerprint,
      relativePath,
      absoluteRoot,
      absolutePath,
      anchorIdentityFingerprint,
      missingSegments,
      existingDirectoryIdentity: existingDirectoryIdentity === null
        ? null
        : clone(existingDirectoryIdentity),
      intentFingerprint: sha256(Buffer.from(JSON.stringify({
        rootKind,
        artifactFingerprint,
        relativePath,
        absolutePath,
        missingSegments,
      }))),
      writes: 0,
    };
    this.calls.push(`plan-location:${rootKind}:${artifactFingerprint}:${relativePath}`);
    return this.locationIntentFault === null ? intent : this.locationIntentFault(intent);
  }

  resolve_service_artifact_location(directory, relativePath, expectedFileSha256) {
    if (arguments.length !== 3) {
      throw nativeError('SERVICE_INVALID', 'resolve_service_artifact_location');
    }
    if (this.platform === 'linux' && directory?.node?.rootKind !== 'releases') {
      throw nativeError('SERVICE_UNSUPPORTED', 'resolve_service_artifact_location');
    }
    this.assertHandle(directory);
    const components = relativePath.split('/');
    if (directory.kind !== 'directory' ||
        directory.node.rootKind !== 'releases' && directory.node.rootKind !== 'shawl' ||
        directory.node.profile !== 'service-release-directory' ||
        components.length === 0 || components.some((part) =>
          part.length === 0 || part === '.' || part === '..' || /[\\:\0]/.test(part)) ||
        !/^[0-9a-f]{64}$/.test(expectedFileSha256)) {
      throw nativeError('SERVICE_INVALID', 'resolve_service_artifact_location');
    }
    let parent = directory.node;
    for (const component of components.slice(0, -1)) {
      const child = parent.entries.get(component);
      if (!child || child.type !== 'directory' ||
          child.profile !== 'service-release-directory' || child.reparse === true) {
        throw nativeError('SERVICE_STALE', 'resolve_service_artifact_location', 0, true);
      }
      parent = child;
    }
    const file = parent.entries.get(components.at(-1));
    if (!file || file.type !== 'file' ||
        file.reparse === true ||
        !['service-release-file', 'service-release-executable'].includes(file.profile) ||
        file.bytes.length !== file.facts.size ||
        file.facts.sha256 !== expectedFileSha256 ||
        sha256(file.bytes) !== expectedFileSha256) {
      throw nativeError('SERVICE_STALE', 'resolve_service_artifact_location', 0, true);
    }
    const rootPath = this.roots.get(directory.node.rootKind).binding.rootPath;
    const separator = this.platform === 'win32' ? '\\' : '/';
    const result = {
      schemaVersion: 1,
      publishedPath: relativePath,
      absolutePath: `${rootPath.replace(/[\\/]$/, '')}${separator}${directory.node.name}${separator}${components.join(separator)}`,
      directoryIdentity: clone(parent.identity),
      fileIdentity: clone(file.identity),
      fileSha256: file.facts.sha256,
      writes: 0,
    };
    this.calls.push(`resolve-location:${directory.node.name}:${relativePath}`);
    return this.locationResultFault === null ? result : this.locationResultFault(result);
  }

  assertHandle(handle) {
    if (!handle || handle.closed) throw nativeError('SERVICE_INVALID', 'fake_handle');
  }

  failPublish(name, when = 'before', occurrence = (this.publishOccurrences.get(name) ?? 0) + 1) {
    this.publishFault = { name, when, occurrence };
  }

  collidePublish(name, bytes = null) {
    this.publishCollision = {
      name,
      bytes: bytes === null ? null : Buffer.from(bytes),
    };
  }

  failArtifactWrite(
    code = 'SERVICE_MANUAL_CLEANUP',
    writes = 1,
    ambiguous = true,
  ) {
    this.artifactWriteFault = { code, writes, ambiguous };
  }

  seedSafeExternalRootParent(rootKind) {
    this.unregisteredRootParents.add(rootKind);
  }

  failRootCreate(
    rootKind,
    code = 'SERVICE_MANUAL_CLEANUP',
    writes = 1,
    ambiguous = true,
  ) {
    this.rootCreateFaults.set(rootKind, { code, writes, ambiguous });
  }

  failDirectory(name, when = 'after') {
    this.directoryFault = { name, when };
  }

  namespace(name) {
    return this.roots.get('control')?.node.entries.get(name);
  }

  serviceDirectory(namespace, serviceKey, create = true) {
    const parent = this.namespace(namespace);
    let directory = parent?.entries.get(serviceKey);
    if (!directory && create) {
      directory = this.directory('service-control-directory', 'control', serviceKey);
      parent.entries.set(serviceKey, directory);
    }
    return directory;
  }

  putRaw(namespace, serviceKey, name, bytes) {
    const parent = serviceKey === null ? this.namespace(namespace) : this.serviceDirectory(namespace, serviceKey);
    parent.entries.set(name, this.file(Buffer.from(bytes)));
  }

  deleteRecord(namespace, serviceKey, name) {
    const parent = serviceKey === null ? this.namespace(namespace) : this.serviceDirectory(namespace, serviceKey, false);
    parent?.entries.delete(name);
  }

  recreateRecordSameBytes(namespace, serviceKey, name) {
    const parent = serviceKey === null
      ? this.namespace(namespace)
      : this.serviceDirectory(namespace, serviceKey, false);
    const prior = parent?.entries.get(name);
    if (!prior || prior.type !== 'file') throw new Error(`missing record ${namespace}/${name}`);
    parent.entries.set(name, this.file(prior.bytes));
  }

  recordBytes(namespace, serviceKey, name) {
    const parent = serviceKey === null
      ? this.namespace(namespace)
      : this.serviceDirectory(namespace, serviceKey, false);
    const record = parent?.entries.get(name);
    if (!record || record.type !== 'file') throw new Error(`missing record ${namespace}/${name}`);
    return Buffer.from(record.bytes);
  }

  seedPublication(rootKind, name) {
    const root = this.roots.get(rootKind) ?? this.makeRoot(rootKind);
    let node = root.node.entries.get(name);
    if (!node) {
      node = this.directory('service-release-directory', rootKind, name);
      root.node.entries.set(name, node);
    }
    return clone(node.identity);
  }

  seedApplicationPublication(manifest, deployment = null) {
    const identity = this.seedPublication(
      'releases',
      manifest.archive.sha256,
    );
    const target = this.roots.get('releases').node.entries.get(
      manifest.archive.sha256,
    );
    const { inventory, bytes } = deployment === null
      ? applicationInventory(manifest.target.platform)
      : { inventory: deployment.inventory, bytes: deployment.inventoryBytes };
    assert.equal(bytes.length, manifest.inventory.byteLength);
    assert.equal(sha256(bytes), manifest.inventory.sha256);
    const put = (path, record, content) => {
      const segments = path.split('/');
      let parent = target;
      for (const segment of segments.slice(0, -1)) {
        let child = parent.entries.get(segment);
        if (!child) {
          child = this.directory(
            'service-release-directory',
            'releases',
            segment,
          );
          parent.entries.set(segment, child);
        }
        parent = child;
      }
      const profile = record.executablePolicy === 'required'
        ? 'service-release-executable'
        : 'service-release-file';
      const file = this.file(content, profile);
      assert.equal(file.bytes.length, record.size);
      assert.equal(sha256(file.bytes), record.sha256);
      parent.entries.set(segments.at(-1), file);
    };
    const inventoryFile = this.file(bytes, 'service-release-file');
    target.entries.set('bundle-files.json', inventoryFile);
    for (const record of inventory.payloadEntries) {
      put(record.path, record, deployment === null
        ? applicationPayloadBytes(record.path)
        : deployment.files.get(record.path));
    }
    return identity;
  }

  seedShawlPublication(manifest) {
    const identity = this.seedPublication(
      'shawl',
      manifest.executable.sha256,
    );
    const target = this.roots.get('shawl').node.entries.get(
      manifest.executable.sha256,
    );
    const executable = this.file(
      Buffer.from(SHAWL_FIXTURE_BYTES),
      'service-release-executable',
    );
    executable.facts = {
      ...executable.facts,
      size: manifest.executable.byteLength,
      sha256: manifest.executable.sha256,
    };
    target.entries.set('shawl.exe', executable);
    return identity;
  }

  recreateControlRootIdentity() {
    const root = this.roots.get('control');
    root.node.identity = this.identity('service-control-directory');
    root.binding.identity = clone(root.node.identity);
    root.binding.bindingFingerprint = sha256(Buffer.from(`recreated:${root.node.identity.securitySha256}`));
  }
}

export function compatibility() {
  return buildDeploymentCompatibility({
    bot: { domains: [{ domain: 'bot-mapping-reader', readableFormats: ['mapping-v1'], writableFormats: ['mapping-v1'] }] },
    daemon: {
      domains: [
        { domain: 'daemon-app-session', readableFormats: ['session-v1'], writableFormats: ['session-v1'] },
        { domain: 'workspace-lifecycle', readableFormats: ['workspace-v1'], writableFormats: ['workspace-v1'] },
      ],
      sdkExternalStateContractFingerprint: hash('9'),
    },
  });
}

export function applicationInventory(platform) {
  const payloadEntries = [
    'bot/src/bot.js',
    'daemon/src/daemon.js',
    'native-control/build/Release/native-control.manifest.json',
  ].map((path) => {
    const bytes = applicationPayloadBytes(path);
    return {
      path,
      size: bytes.length,
      sha256: sha256(bytes),
      executablePolicy: 'forbidden',
    };
  });
  const inventory = buildBundleInventory({
    payloadEntries,
  }, { platform });
  return Object.freeze({
    inventory,
    bytes: canonicalJsonBytes(inventory, {
      maxBytes: 32 * 1024 * 1024,
      maxDepth: 16,
      maxNodes: 600_032,
    }),
  });
}

function scratchTarHeader(path, size) {
  const value = new Header({
    path,
    mode: 0o644,
    uid: 0,
    gid: 0,
    size,
    mtime: new Date(0),
    type: 'File',
    linkpath: '',
    uname: '',
    gname: '',
    devmaj: 0,
    devmin: 0,
  });
  value.encode();
  return Buffer.from(value.block);
}

function scratchTarEntry(path, bytes) {
  const body = Buffer.from(bytes);
  const remainder = body.length % 512;
  const padding = remainder === 0 ? Buffer.alloc(0) : Buffer.alloc(512 - remainder);
  return Buffer.concat([scratchTarHeader(path, body.length), body, padding]);
}

export function buildArchiveApplication(installation, {
  sequence = 1,
  version = '1.0.0',
  payloadSeed = 'scratch-payload',
  flatPayloadEntries = 0,
} = {}) {
  const files = new Map([
    ['bot/src/bot.js', Buffer.from(`${payloadSeed}:bot`)],
    ['daemon/src/daemon.js', Buffer.from(`${payloadSeed}:daemon`)],
    [
      'native-control/build/Release/native-control.manifest.json',
      Buffer.from(`${payloadSeed}:native`),
    ],
    ['lib/data', Buffer.from(`${payloadSeed}:lib`)],
  ]);
  for (let index = 0; index < flatPayloadEntries; index += 1) {
    files.set(`flat-${String(index).padStart(6, '0')}`, Buffer.from(`${payloadSeed}:${index}`));
  }
  const inventory = buildBundleInventory({
    payloadEntries: [...files].map(([path, bytes]) => ({
      path,
      size: bytes.length,
      sha256: sha256(bytes),
      executablePolicy: 'forbidden',
    })),
  }, { platform: 'linux' });
  const inventoryBytes = canonicalJsonBytes(inventory, {
    maxBytes: 32 * 1024 * 1024,
    maxDepth: 16,
    maxNodes: 600_032,
  });
  const archive = Buffer.from(gzipSync(Buffer.concat([
    scratchTarEntry('bundle-files.json', inventoryBytes),
    ...[...files].map(([path, bytes]) => scratchTarEntry(path, bytes)),
    Buffer.alloc(1024),
  ]), { level: 6 }));
  archive[9] = 255;
  const manifest = installation.verifyManifest(
    buildApplicationDeploymentManifest({
      signingKeyId: 'deployment-test',
      releaseId: `v${version}`,
      releaseVersion: version,
      releaseSequence: sequence,
      source: {
        repository: 'kogangdon/gjc-remote',
        tag: `v${version}`,
        commit: '1'.repeat(40),
        tree: '2'.repeat(40),
        bunLockSha256: hash('3'),
      },
      target: { platform: 'linux', architecture: 'x64' },
      archive: {
        name: `gjc-remote-service-${version}-linux-x64.tar.gz`,
        mediaType: 'application/gzip',
        byteLength: archive.length,
        sha256: sha256(archive),
        entryCount: inventory.payloadEntryCount + 1,
      },
      inventory: {
        path: 'bundle-files.json',
        byteLength: inventoryBytes.length,
        sha256: sha256(inventoryBytes),
        payloadEntryCount: inventory.payloadEntryCount,
        unpackedPayloadBytes: inventory.unpackedPayloadBytes,
        treeFingerprint: inventory.treeFingerprint,
      },
      entrypoints: { bot: 'bot/src/bot.js', daemon: 'daemon/src/daemon.js' },
      runtimes: {
        node: { minimumVersion: '26.0.0' },
        bun: { minimumVersion: '1.4.0' },
      },
      nativeControl: {
        manifestPath: 'native-control/build/Release/native-control.manifest.json',
        manifestFingerprint: hash('5'),
        contractVersion: 5,
        contractRevision: 3,
      },
      wireCapabilities: ['gate_presentation_v1'],
      compatibility: compatibility(),
    }),
  );
  return {
    archive,
    files,
    inventory,
    inventoryBytes,
    manifest,
    payloadBytes: files.get('lib/data'),
  };
}

function applicationPayloadBytes(path) {
  return Buffer.from(`service-store fixture payload: ${path}`);
}
