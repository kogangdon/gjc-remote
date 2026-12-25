// In-memory fake of the successor native surface, for tests that cannot (or must
// not) use the compiled addon. It models only what the CONTROL session depends on:
// the three-lock gate, handle kinds and parents, the directory/file allow-lists and
// operand rules of service-successor-locks-linux.inc, create-only and compare-and-set
// publication, writes counts, an ordered call log and fault injection. It is test
// equipment, not a second implementation of the store.
import { createHash } from 'node:crypto';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import {
  buildServiceStoreRegistration, serviceNativeIdentityFingerprint, serviceRolesFingerprint,
} from '@gjc-remote/shared/service-lifecycle-envelope';

export const SUCCESSOR_FAKE_KEY = 'gjc-first-install-daemon-16ea138cc41a90c78d3a0fbea270c0df7b512cbdfcb441879ec7cca455022134';
const CONTROL_CHILDREN = new Set(['transaction', 'manifest', 'reference', 'tombstone', 'floor', 'manual', 'locks']);
const SERVICE_NAMESPACES = new Set(['transaction', 'manifest', 'tombstone', 'manual']);
const MANIFEST_NAMES = new Set(['current.json', 'previous.json', 'current-resource.json', 'previous-resource.json', 'startup.json']);
const LOCK_RANK = { artifact: 1, 'shared-template': 2, 'service-key': 3 };
const ROLE_KEYS = ['management', 'bot', 'recovery', 'daemon', 'system'];
const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');

function nativeError(code, operation, writes = 0, ambiguous = false) {
  return Object.assign(new Error(`${operation} failed`), { code, operation, writes, ambiguous });
}

function renderArg(value, names) {
  if (Buffer.isBuffer(value)) return { bytes: value.toString('hex') };
  if (value !== null && typeof value === 'object') {
    if (names.has(value)) return names.get(value);
    if (Array.isArray(value)) return value.map((item) => renderArg(item, names));
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, renderArg(item, names)]));
  }
  return value;
}

function uidRoles(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value) || Object.getPrototypeOf(value) !== Object.prototype ||
      Reflect.ownKeys(value).length !== ROLE_KEYS.length || !ROLE_KEYS.every((key) => Object.hasOwn(value, key))) return false;
  return ROLE_KEYS.every((key) => {
    const field = Object.getOwnPropertyDescriptor(value, key);
    const role = field && Object.hasOwn(field, 'value') ? field.value : null;
    if (role === null || typeof role !== 'object' || Array.isArray(role) || Object.getPrototypeOf(role) !== Object.prototype ||
        Reflect.ownKeys(role).length !== 2 || !Object.hasOwn(role, 'kind') || !Object.hasOwn(role, 'value')) return false;
    const kind = Object.getOwnPropertyDescriptor(role, 'kind');
    const uid = Object.getOwnPropertyDescriptor(role, 'value');
    if (!kind || !Object.hasOwn(kind, 'value') || kind.value !== 'uid' || !uid || !Object.hasOwn(uid, 'value') ||
        typeof uid.value !== 'string' || !/^uid:(?:0|[1-9][0-9]{0,9})$/.test(uid.value)) return false;
    return Number(uid.value.slice(4)) <= 0xffffffff;
  });
}

export function createSuccessorStoreNative({ layout = true, registration: suppliedRegistration = null,
  registrationFacts: suppliedRegistrationFacts = null } = {}) {
  let counter = 0;
  const next = () => String(++counter);
  const calls = [];
  const faults = [];
  const closeFaults = new Set();
  const counts = new Map();
  const names = new Map();
  const handles = new WeakMap();
  let closes = 0;
  const everOpened = [];
  let root = null;
  const locks = [];

  const dirNode = () => ({ kind: 'dir', inode: next(), identityOverride: null, children: new Map() });
  const fileNode = (bytes, facts = null) => ({ kind: 'file', inode: next(), bytes: Buffer.from(bytes), factsOverride: facts });
  const dirIdentity = (node) => node.identityOverride ?? ({ profile: 'service-control-directory', kind: 'linux-service-object-v1', device: '64768',
    inode: node.inode, mode: 16832, owner: 'uid:1000', securitySha256: sha(`d${node.inode}`) });
  const factsOf = (node) => node.factsOverride ?? ({ kind: 'linux-file-v1', device: '64768', inode: node.inode, size: node.bytes.length,
    sha256: sha(node.bytes), mode: 33152, owner: 'uid:1000', securitySha256: sha(`f${node.inode}`) });
  const fileIdentity = (node) => {
    const facts = factsOf(node);
    return { profile: 'service-control-file', kind: 'linux-service-object-v1', device: facts.device,
      inode: facts.inode, mode: facts.mode, owner: facts.owner, securitySha256: facts.securitySha256 };
  };
  const identityOf = (node) => (node.kind === 'dir' ? dirIdentity(node) : fileIdentity(node));
  const same = (left, right) => JSON.stringify(left) === JSON.stringify(right);

  const control = dirNode();
  function node(path) {
    let current = control;
    for (const name of path) {
      current = current?.kind === 'dir' ? current.children.get(name) : undefined;
      if (current === undefined) return undefined;
    }
    return current;
  }
  function ensure(path) {
    let current = control;
    for (const name of path) {
      if (!current.children.has(name)) current.children.set(name, dirNode());
      current = current.children.get(name);
    }
    return current;
  }
  if (layout) {
    for (const path of [['transaction', SUCCESSOR_FAKE_KEY], ['manifest', SUCCESSOR_FAKE_KEY], ['reference'], ['tombstone'],
      ['floor', 'history'], ['manual'], ['locks']]) ensure(path);
    if (suppliedRegistration !== null) {
      for (const [name, identity] of Object.entries(suppliedRegistration.rootBinding.directoryIdentities)) {
        const directory = control.children.get(name);
        if (directory?.kind === 'dir') directory.identityOverride = structuredClone(identity);
      }
      const history = control.children.get('floor').children.get('history');
      history.identityOverride = structuredClone(suppliedRegistration.historyRootIdentity);
    }
  }

  function newHandle(kind, fields) {
    const handle = Object.freeze({});
    const state = { kind, id: `h${next()}`, closed: false, children: 0, ...fields };
    everOpened.push(state);
    handles.set(handle, state);
    names.set(handle, state.id);
    return handle;
  }
  function mint(value, kind) {
    const state = value !== null && typeof value === 'object' ? handles.get(value) : undefined;
    if (state === undefined || state.closed || (kind && state.kind !== kind)) throw nativeError('SERVICE_INVALID', 'handle');
    return state;
  }
  const allHeld = () => root !== null && !root.closed && locks.length === 3 && locks.every((lock) => !lock.closed);

  function placeOf(state) {
    const path = [];
    let current = state;
    while (current.kind === 'dir') { path.unshift(current.name); current = current.parent; }
    return current === root ? path : null;
  }
  const bound = (path) => path.length >= 2 && SERVICE_NAMESPACES.has(path[0]) && path[1] === SUCCESSOR_FAKE_KEY;

  function authorizes(target, lockState, exclusive) {
    if (lockState.kind !== 'lock' || lockState.closed || (exclusive && !lockState.exclusive)) return false;
    const path = target.kind === 'root' ? [] : placeOf(target);
    if (path === null) return false;
    if (bound(path)) return lockState.scope === 'artifact' || (lockState.scope === 'service-key' && lockState.key === SUCCESSOR_FAKE_KEY);
    return lockState.scope === 'artifact';
  }

  function directoryOpenAllowed(path, name, create) {
    if (path.length === 0) return !create && name !== 'locks' && CONTROL_CHILDREN.has(name);
    if (path.length === 1) {
      if (SERVICE_NAMESPACES.has(path[0])) return name === SUCCESSOR_FAKE_KEY && (!create || path[0] === 'tombstone');
      return path[0] === 'floor' && name === 'history' && !create;
    }
    return path.length === 2 && path[0] === 'floor' && path[1] === 'history';
  }
  const entryName = (name) => /^entry-[0-9]{16}\.json$/.test(name);
  function publishAllowed(path, name, expectedNull) {
    if (path.length === 0 || path[0] === 'locks') return false;
    if (path.length === 2 && path[1] === SUCCESSOR_FAKE_KEY) {
      if (path[0] === 'transaction') return entryName(name) ? expectedNull : name === 'head.json' && !expectedNull;
      if (path[0] === 'manifest') return MANIFEST_NAMES.has(name);
      if (path[0] === 'tombstone') return name === 'current.json' && expectedNull;
      return false;
    }
    if (path.length === 1) {
      if (path[0] === 'reference') return name === `${SUCCESSOR_FAKE_KEY}.json` && !expectedNull;
      if (path[0] === 'floor') return (name === 'application-linux-x64.json' || name === 'application-linux-x64.witness.json') && !expectedNull;
      return false;
    }
    return path.length === 3 && path[0] === 'floor' && path[1] === 'history' &&
      (name === 'intent.json' || name === 'state.json') && expectedNull;
  }
  const removeAllowed = (path, name) => path.length === 2 && path[0] === 'manifest' && path[1] === SUCCESSOR_FAKE_KEY && MANIFEST_NAMES.has(name);

  function expectedOperand(value) {
    if (value === null) return null;
    const shape = value !== null && typeof value === 'object' && Object.keys(value).sort().join() === 'bytes,facts' &&
      Buffer.isBuffer(value.bytes) && value.facts !== null && typeof value.facts === 'object';
    if (!shape || value.facts.size !== value.bytes.length || value.facts.sha256 !== sha(value.bytes)) return undefined;
    return value;
  }

  function wrap(method, implementation, gated = true) {
    return function native(...args) {
      const entry = { method, args: args.map((arg) => renderArg(arg, names)) };
      calls.push(entry);
      const nth = (counts.get(method) ?? 0) + 1;
      counts.set(method, nth);
      const fault = faults.find((item) => item.method === method && item.nth === nth);
      try {
        if (gated && !allHeld()) throw nativeError('SERVICE_INVALID', method);
        if (fault !== undefined && !fault.afterEffect) throw fault.error;
        const result = implementation(...args);
        if (fault !== undefined) throw fault.error;
        entry.outcome = 'ok';
        if (result !== null && typeof result === 'object' && names.has(result.handle)) entry.opened = names.get(result.handle);
        return result;
      } catch (error) {
        entry.outcome = error.code;
        throw error;
      }
    };
  }

  const exports = {
    open_successor_control: wrap('open_successor_control', (roles, origin) => {
      if (root !== null || !uidRoles(roles) || origin === null || typeof origin !== 'object' ||
          typeof origin.bindingFingerprint !== 'string') throw nativeError('SERVICE_INVALID', 'open_successor_control');
      const handle = newHandle('root', { access: 'write', node: control });
      root = handles.get(handle);
      const directories = {};
      for (const [name, child] of control.children) if (child.kind === 'dir') directories[name] = dirIdentity(child);
      return { handle, rootBinding: { directoryIdentities: directories, bindingFingerprint: origin.bindingFingerprint }, writes: 0 };
    }, false),

    acquire_successor_lock: wrap('acquire_successor_lock', (rootHandle, scope, key, pair) => {
      const state = mint(rootHandle, 'root');
      const rank = LOCK_RANK[scope];
      if (state !== root || rank === undefined || locks.length !== rank - 1 || (rank === 3 ? key !== SUCCESSOR_FAKE_KEY : key !== null) ||
          pair === null || typeof pair !== 'object' || Object.keys(pair).sort().join() !== 'lock,witness') {
        throw nativeError('SERVICE_INVALID', 'acquire_successor_lock');
      }
      const handle = newHandle('lock', { scope, key, exclusive: true, parent: root });
      locks.push(handles.get(handle));
      root.children += 1;
      return { handle, identity: { ...pair.lock }, writes: 0 };
    }, false),

    close_service_handle: wrap('close_service_handle', (handle) => {
      const state = mint(handle);
      closes += 1;
      if (state.children !== 0 || (state.kind === 'lock' && locks.at(-1) !== state)) throw nativeError('SERVICE_PENDING', 'close_service_handle');
      const failing = closeFaults.has(closes);
      state.closed = true;
      if (state === root) root = null;
      if (state.kind === 'lock') { locks.pop(); state.parent.children -= 1; }
      else if (state.kind === 'dir') state.parent.children -= 1;
      if (failing) throw nativeError('SERVICE_MANUAL_CLEANUP', 'close_service_handle', 0, true);
      return undefined;
    }, false),

    open_service_directory: wrap('open_service_directory', (parentHandle, name, access, expected, lockHandle) => {
      const refuse = () => nativeError('SERVICE_INVALID', 'open_service_directory');
      const parent = mint(parentHandle);
      const path = parent.kind === 'root' ? [] : placeOf(parent);
      if (path === null || (parent.kind !== 'root' && parent.kind !== 'dir') || typeof name !== 'string') throw refuse();
      if (!['read-existing', 'write-existing', 'create-new'].includes(access)) throw refuse();
      const create = access === 'create-new';
      if (!directoryOpenAllowed(path, name, create)) throw refuse();
      if (lockHandle === null ? access !== 'read-existing' : false) throw refuse();
      if (create !== (expected === null)) throw refuse();
      let lock = null;
      if (lockHandle !== null) {
        lock = mint(lockHandle, 'lock');
        if (!locks.includes(lock)) throw refuse();
      }
      if (access !== 'read-existing' && parent.access !== 'write') throw refuse();
      if (lock !== null && access !== 'read-existing') {
        const special = SERVICE_NAMESPACES.has(path[0]) && path.length === 1 && lock.scope === 'service-key' && lock.key === name;
        if (!special && !authorizes(parent, lock, true)) throw nativeError('SERVICE_ACCESS_DENIED', 'open_service_directory');
      }
      let target = parent.node.children.get(name);
      let writes = 0;
      if (create) {
        if (target !== undefined) throw nativeError('SERVICE_ALREADY_EXISTS', 'open_service_directory');
        target = dirNode();
        parent.node.children.set(name, target);
        writes = 1;
      } else if (target?.kind !== 'dir' || !same(identityOf(target), expected)) {
        throw nativeError('SERVICE_STALE', 'open_service_directory');
      }
      const handle = newHandle('dir', { name, parent, node: target, access: access === 'read-existing' ? 'read' : 'write' });
      parent.children += 1;
      return { handle, identity: dirIdentity(target), writes };
    }),

    read_service_file: wrap('read_service_file', (parentHandle, name, maximum) => {
      const parent = mint(parentHandle);
      const path = parent.kind === 'root' ? [] : placeOf(parent);
      if (path === null || path[0] === 'locks' || typeof name !== 'string' || !Number.isSafeInteger(maximum) || maximum < 0) {
        throw nativeError('SERVICE_INVALID', 'read_service_file');
      }
      const file = parent.node.children.get(name);
      if (file === undefined) return null;
      if (file.kind !== 'file' || file.bytes.length > maximum) throw nativeError('SERVICE_STALE', 'read_service_file', 0, true);
      return { bytes: Buffer.from(file.bytes), facts: factsOf(file), writes: 0 };
    }),

    list_service_directory: wrap('list_service_directory', (directoryHandle, maximum, lockHandle) => {
      const directory = mint(directoryHandle);
      const lock = mint(lockHandle, 'lock');
      const path = directory.kind === 'root' ? [] : placeOf(directory);
      if (path === null || !locks.includes(lock) || !Number.isSafeInteger(maximum) || maximum < 1 || !authorizes(directory, lock, false)) {
        throw nativeError('SERVICE_INVALID', 'list_service_directory');
      }
      const entries = [...directory.node.children].map(([name, child]) => ({ name, identity: identityOf(child) }))
        .sort((a, b) => (a.name < b.name ? -1 : 1));
      if (entries.length > maximum) throw nativeError('SERVICE_PENDING', 'list_service_directory', 0, true);
      return { directoryIdentity: dirIdentity(directory.node), entries, writes: 0 };
    }),

    publish_service_file_atomic: wrap('publish_service_file_atomic', (parentHandle, name, bytes, expected, lockHandle) => {
      const refuse = () => nativeError('SERVICE_INVALID', 'publish_service_file_atomic');
      const parent = mint(parentHandle);
      const path = parent.kind === 'root' ? [] : placeOf(parent);
      const operand = expectedOperand(expected);
      if (path === null || typeof name !== 'string' || !Buffer.isBuffer(bytes) || operand === undefined) throw refuse();
      if (!publishAllowed(path, name, expected === null)) throw refuse();
      const lock = mint(lockHandle, 'lock');
      if (!locks.includes(lock) || parent.access !== 'write' || !authorizes(parent, lock, true)) throw refuse();
      const prior = parent.node.children.get(name);
      if (expected === null && prior !== undefined) throw nativeError('SERVICE_ALREADY_EXISTS', 'publish_service_file_atomic');
      if (expected !== null && (prior?.kind !== 'file' || !prior.bytes.equals(operand.bytes) || !same(factsOf(prior), operand.facts))) {
        throw nativeError('SERVICE_STALE', 'publish_service_file_atomic');
      }
      const published = fileNode(bytes);
      parent.node.children.set(name, published);
      return { facts: factsOf(published), writes: expected === null ? 1 : 2 };
    }),

    remove_service_object_exact: wrap('remove_service_object_exact', (parentHandle, name, expected, lockHandle) => {
      const refuse = () => nativeError('SERVICE_INVALID', 'remove_service_object_exact');
      const parent = mint(parentHandle);
      const path = parent.kind === 'root' ? [] : placeOf(parent);
      const operand = expectedOperand(expected);
      if (path === null || typeof name !== 'string' || expected === null || operand === undefined || !removeAllowed(path, name)) throw refuse();
      const lock = mint(lockHandle, 'lock');
      if (!locks.includes(lock) || parent.access !== 'write' || !authorizes(parent, lock, true)) throw refuse();
      const prior = parent.node.children.get(name);
      if (prior?.kind !== 'file' || !prior.bytes.equals(operand.bytes) || !same(factsOf(prior), operand.facts)) {
        throw nativeError('SERVICE_STALE', 'remove_service_object_exact');
      }
      parent.node.children.delete(name);
      return { removed: true, writes: 1 };
    }),
  };

  let savedOpenInput;

  return {
    native: Object.freeze(exports),
    // Name of a handle as it appears in the log; calls that created one carry it as `opened`.
    nameOf: (handle) => names.get(handle),
    // Ordered log of every native call: { method, args (plain), outcome, opened? }.
    calls,
    // Fail the n-th call (1-based) of `method` with `error`. With afterEffect the effect (including a replacement rename) happens first.
    failCall(method, nth, error, { afterEffect = false } = {}) {
      faults.push({ method, nth, afterEffect, error: Object.assign(new Error(`${method} injected`), error) });
    },
    // Make the n-th close_service_handle call (1-based, over the whole run) close and then throw SERVICE_MANUAL_CLEANUP.
    failClose(nth) { closeFaults.add(nth); },
    seedFile(path, bytes, facts = null) {
      ensure(path.slice(0, -1)).children.set(path.at(-1), fileNode(bytes, facts === null ? null : structuredClone(facts)));
    },
    // Replace a file behind the session's back (new inode, as a real external rewrite would produce).
    tamper(path, bytes) {
      ensure(path.slice(0, -1)).children.set(path.at(-1), fileNode(bytes));
    },
    bytesAt(path) {
      const found = node(path);
      return found?.kind === 'file' ? Buffer.from(found.bytes) : null;
    },
    namesAt(path) {
      const found = node(path);
      return found?.kind === 'dir' ? [...found.children.keys()].sort() : null;
    },
    makeDirectory(path, identity = null) {
      const directory = ensure(path);
      if (identity !== null) directory.identityOverride = structuredClone(identity);
    },
    removePath(path) { node(path.slice(0, -1))?.children.delete(path.at(-1)); },
    // Identities and origin accepted by the fake's open/acquire calls.
    openInput() {
      const id = (tag, profile = 'service-control-file') => ({ profile, kind: 'linux-service-object-v1', device: '64768',
        inode: `9${tag}`, mode: 33152, owner: 'uid:1000', securitySha256: sha(`o${tag}`) });
      const pair = (tag) => ({ lock: id(`1${tag}`), witness: id(`2${tag}`) });
      if (savedOpenInput !== undefined) return structuredClone(savedOpenInput);
      const defaultRoles = { management: 1000, bot: 999, recovery: 995, daemon: 997, system: 0 };
      const roles = suppliedRegistration === null ? defaultRoles : Object.fromEntries(Object.entries(suppliedRegistration.roles)
        .map(([name, role]) => [name, Number(role.value.slice(4))]));
      let bindingFingerprint = suppliedRegistration?.rootBinding.bindingFingerprint ?? sha('binding');
      let registrationIdentity = id('3');
      let registrationSha256 = sha('registration');
      let historyIdentity = id('2', 'service-control-directory');
      if (layout) {
        const directoryIdentities = Object.fromEntries(['transaction', 'manifest', 'reference', 'tombstone', 'floor', 'manual', 'locks']
          .map((name) => [name, dirIdentity(control.children.get(name))]));
        const history = dirIdentity(control.children.get('floor').children.get('history'));
        const serviceRoles = suppliedRegistration?.roles ?? Object.fromEntries(Object.entries(roles)
          .map(([name, uid]) => [name, { kind: 'uid', value: `uid:${uid}` }]));
        let registration = suppliedRegistration;
        if (registration === null) {
          const rootBinding = {
            schemaVersion: 1, rootKind: 'control', rootPath: '/var/lib/gjc-remote/control', rootNonce: 'a'.repeat(32),
            rolesFingerprint: serviceRolesFingerprint(serviceRoles, 'linux'), identity: dirIdentity(control),
            directoryIdentities, bindingFingerprint,
          };
          registration = buildServiceStoreRegistration({
            platform: 'linux', architecture: 'x64', roles: serviceRoles,
            serviceRolesFingerprint: serviceRolesFingerprint(serviceRoles, 'linux'), rootBinding,
            historyRootIdentity: history,
            historyRootIdentityFingerprint: serviceNativeIdentityFingerprint(history, 'linux', 'service-control-directory'),
          });
        }
        bindingFingerprint = registration.rootBinding.bindingFingerprint;
        const bytes = canonicalJsonBytes(registration);
        const file = fileNode(bytes, suppliedRegistrationFacts);
        control.children.get('floor').children.set('store-registration.json', file);
        registrationIdentity = fileIdentity(file);
        registrationSha256 = sha(bytes);
        historyIdentity = registration.historyRootIdentity;
      }
      savedOpenInput = {
        roles,
        origin: {
          bindingFingerprint, rootWitness: id('1'), history: historyIdentity,
          registration: registrationIdentity, registrationSha256, incarnation: id('4'), incarnationSha256: sha('incarnation'),
        },
        locks: { artifact: pair('1'), 'shared-template': pair('2'), 'service-key': pair('3') },
      };
      return structuredClone(savedOpenInput);
    },
    ownsHandle: (handle) => handles.has(handle),
    openHandles() {
      return everOpened.filter((state) => !state.closed).length;
    },
  };
}
