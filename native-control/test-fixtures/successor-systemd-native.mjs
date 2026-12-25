import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { LINUX_SUCCESSOR_UNIT as UNIT } from '../src/service-linux-successor-command.js';

// Deterministic in-memory double of the seven successor native calls that touch
// the unit objects, the cgroup, process facts and the boot id. It models only
// the contract the service controller relies on (addon.cc SuccessorPublishLinuxObject,
// SuccessorRemoveLinuxObject and the shared functions they delegate to): a
// mutation is one compare-and-set against the full snapshot, needs a mutate
// scope and the held service-key lock, and a stale operand writes nothing.
// It is not the real addon and proves nothing about root, systemd or the
// kernel. Any property read outside the seven names is logged and throws.

export const SUCCESSOR_SYSTEMD_NATIVE_NAMES = Object.freeze([
  'open_linux_service_scope', 'read_linux_service_object', 'publish_linux_service_object',
  'remove_linux_service_object', 'read_linux_service_cgroup', 'read_process_facts', 'read_boot_id',
]);

const PARENT = Object.freeze({
  kind: 'linux-parent-v1', device: '64768', inode: '2', mode: 0o40755, owner: 'uid:0',
});
const ROLE_KEYS = ['management', 'bot', 'recovery', 'daemon', 'system'];

function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function nativeError(code, operation, writes = 0, ambiguous = false) {
  return Object.assign(new Error(`${operation} failed`), { code, operation, writes, ambiguous });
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

export function createSuccessorSystemdNative({ serviceKey, roles, locks, cgroupPath }) {
  const calls = [];
  const scopeHandles = new Set();
  let nativeGateLatched = false;
  let inode = 100;
  const nextIdentity = () => ({ device: '64768', inode: String(inode += 1) });
  const objects = {
    'daemon-template': { state: 'file', bytes: Buffer.from('[Service]\nExecStart=/usr/bin/false\n') },
    'daemon-dropin-directory': { state: 'directory' },
    'daemon-dropin': { state: 'absent' },
    'enablement-link': { state: 'absent' },
    'enablement-directory': { state: 'directory' },
  };
  for (const entry of Object.values(objects)) entry.identity = nextIdentity();
  let cgroup = null;

  const snapshot = (kind) => {
    const object = objects[kind];
    // Without its directory the drop-in is reported as parent-absent, with no container.
    const contained = kind === 'daemon-dropin' && objects['daemon-dropin-directory'].state === 'directory';
    const base = {
      objectKind: kind, state: kind === 'daemon-dropin' && !contained ? 'parent-absent' : object.state,
      parentIdentity: { ...PARENT }, containerIdentity: contained ? { ...PARENT } : null,
      bytes: null, facts: null, target: null,
    };
    if (object.state === 'file') {
      base.bytes = Buffer.from(object.bytes);
      base.facts = {
        kind: 'linux-file-v1', ...object.identity, size: object.bytes.length, sha256: sha256(object.bytes),
        mode: 0o100644, owner: 'uid:0', securitySha256: 'f'.repeat(64),
      };
    } else if (object.state === 'directory') {
      base.facts = { ...PARENT, ...object.identity };
    } else if (object.state === 'symlink') {
      base.facts = { kind: 'linux-symlink-v1', ...object.identity, mode: 0o120777, owner: 'uid:0' };
      base.target = object.target;
    }
    return base;
  };

  const requireScope = (scope, access, operation) => {
    if (scope === null || typeof scope !== 'object' || scope.kind !== 'scope' ||
        (access !== null && scope.access !== access) || !isDeepStrictEqual(scope.roles, roles)) {
      throw nativeError('SERVICE_INVALID', operation);
    }
  };
  const requireLock = (lock, operation) => {
    if (lock !== locks.serviceKey) throw nativeError('SERVICE_INVALID', operation);
  };

  const methods = {
    open_linux_service_scope(...args) {
      calls.push({ name: 'open_linux_service_scope', args });
      const [givenRoles, key, access] = args;
      if (nativeGateLatched) throw nativeError('SERVICE_MANUAL_CLEANUP', 'open_linux_service_scope', 0, true);
      if (args.length !== 3 || !uidRoles(givenRoles) || !isDeepStrictEqual(givenRoles, roles) ||
          (key !== null && key !== serviceKey) || (access !== 'read-existing' && access !== 'mutate')) {
        throw nativeError('SERVICE_INVALID', 'open_linux_service_scope');
      }
      const handle = { kind: 'scope', key, access, roles: givenRoles };
      scopeHandles.add(handle);
      calls.at(-1).opened = handle;
      return { handle, parentIdentity: { ...PARENT }, writes: 0 };
    },
    read_linux_service_object(...args) {
      calls.push({ name: 'read_linux_service_object', args });
      const [scope, kind] = args;
      requireScope(scope, null, 'read_linux_service_object');
      if (args.length !== 2 || !Object.hasOwn(objects, kind)) throw nativeError('SERVICE_INVALID', 'read_linux_service_object');
      return { snapshot: snapshot(kind), writes: 0 };
    },
    publish_linux_service_object(...args) {
      calls.push({ name: 'publish_linux_service_object', args });
      const [scope, kind, bytes, expected, lock] = args;
      const operation = 'publish_linux_service_object';
      requireScope(scope, 'mutate', operation);
      requireLock(lock, operation);
      if (args.length !== 5 || (kind !== 'daemon-dropin' && kind !== 'enablement-link') ||
          scope.key !== serviceKey || (kind === 'daemon-dropin') !== Buffer.isBuffer(bytes)) {
        throw nativeError('SERVICE_INVALID', operation);
      }
      const object = objects[kind];
      if (expected === null ? object.state !== 'absent' : (kind !== 'daemon-dropin' || object.state !== 'file' ||
          !isDeepStrictEqual(expected, snapshot(kind)))) {
        throw nativeError(expected === null ? 'SERVICE_ALREADY_EXISTS' : 'SERVICE_STALE', operation);
      }
      if (kind === 'daemon-dropin' && objects['daemon-dropin-directory'].state !== 'directory') {
        throw nativeError('SERVICE_STALE', operation);
      }
      object.identity = nextIdentity();
      if (kind === 'daemon-dropin') {
        object.state = 'file';
        object.bytes = Buffer.from(bytes);
      } else {
        object.state = 'symlink';
        object.target = '/etc/systemd/system/gjc-remote-daemon@.service';
      }
      return { snapshot: snapshot(kind), writes: 2 };
    },
    remove_linux_service_object(...args) {
      calls.push({ name: 'remove_linux_service_object', args });
      const [scope, kind, expected, lock] = args;
      const operation = 'remove_linux_service_object';
      requireScope(scope, 'mutate', operation);
      requireLock(lock, operation);
      if (args.length !== 4 || !['enablement-link', 'daemon-dropin', 'daemon-dropin-directory'].includes(kind) ||
          scope.key !== serviceKey) throw nativeError('SERVICE_INVALID', operation);
      const object = objects[kind];
      if (object.state === 'absent' || !isDeepStrictEqual(expected, snapshot(kind))) {
        throw nativeError('SERVICE_STALE', operation);
      }
      // The directory is removed only when empty.
      if (kind === 'daemon-dropin-directory' && objects['daemon-dropin'].state !== 'absent') {
        throw nativeError('SERVICE_STALE', operation);
      }
      object.state = 'absent';
      delete object.bytes;
      delete object.target;
      return { snapshot: snapshot(kind), writes: kind === 'daemon-dropin-directory' ? 2 : 1 };
    },
    read_linux_service_cgroup(...args) {
      calls.push({ name: 'read_linux_service_cgroup', args });
      if (args.length !== 1 || args[0] !== cgroupPath) throw nativeError('SERVICE_INVALID', 'read_linux_service_cgroup');
      return cgroup === null ? null : structuredClone(cgroup);
    },
    read_process_facts(...args) {
      calls.push({ name: 'read_process_facts', args });
      return null;
    },
    read_boot_id(...args) {
      calls.push({ name: 'read_boot_id', args });
      return `linux:${'0'.repeat(8)}-0000-0000-0000-${'0'.repeat(12)}`;
    },
  };

  const native = new Proxy(methods, {
    get(target, name) {
      if (typeof name === 'string' && SUCCESSOR_SYSTEMD_NATIVE_NAMES.includes(name)) return target[name];
      calls.push({ name: String(name), args: [], outside: true });
      throw new Error(`call outside the seven native names: ${String(name)}`);
    },
  });

  return {
    native,
    calls,
    setContext(context) {
      roles = context.roles;
      locks = context.locks;
    },
    closeScope(handle) {
      calls.push({ name: 'close_service_handle', args: [handle] });
      if (!scopeHandles.delete(handle)) throw nativeError('SERVICE_INVALID', 'close_service_handle');
      return undefined;
    },
    set(kind, patch) { Object.assign(objects[kind], patch, { identity: nextIdentity() }); },
    setCgroup(value) { cgroup = value; },
    latchNativeGate() { nativeGateLatched = true; },
    snapshot,
  };
}

// PID 1 as measured on systemd 255.4 with the real template: a running unit keeps
// what it last loaded until a reload, while a stopped unit is unloaded and read
// from disk again for every query, with its dependency lists in any order.
export function successorManager(state) {
  const { dropin: file, enablementLink } = state.objects;
  const disk = { dropin: file.state === 'file' ? file.bytes.toString('utf8') : null, linked: enablementLink.state === 'symlink',
    foreign: [...state.foreign] };
  const live = state.process !== null;
  const { pid = 77, invocationId = '1'.repeat(32), reported } = state.process ?? {};
  if (!live) state.loaded = disk;
  const { dropin, linked, foreign } = state.loaded;
  const setting = (name) => dropin?.split('\n').findLast((line) => line.startsWith(`${name}=`))?.slice(name.length + 1);
  const command = setting('ExecStart') ?? '/usr/bin/false';
  const turn = live ? state.reloads : (state.queries += 1);
  const list = (...names) => names.map((_, index) => names[(index + turn) % names.length]).join(' ');
  const ran = live && reported;
  return {
    Type: 'simple', Restart: setting('Restart') ?? 'on-failure', RestartUSec: '10s', TimeoutStopUSec: '35s',
    MainPID: live ? String(pid) : '0', UID: live ? '997' : '[not set]',
    ExecMainStartTimestamp: live ? 'Thu 2026-12-24 08:46:20 UTC' : '',
    ExecStart: `{ path=${command.split(' ')[0]} ; argv[]=${command} ; ignore_errors=${state.ignoreErrors ?? 'no'} ; ` +
      `start_time=[${ran ? 'Thu 2026-12-24 08:46:20 UTC' : 'n/a'}] ; stop_time=[n/a] ; pid=${ran ? pid : 0} ; code=(null) ; status=0/0 }`,
    Slice: 'system.slice', ControlGroup: live ? `/system.slice/${UNIT}` : '', Environment: setting('Environment') ?? '',
    WorkingDirectory: setting('WorkingDirectory') ?? '', User: 'gjc-daemon', KillMode: 'control-group',
    Requires: list('system.slice', 'sysinit.target'), WantedBy: linked ? 'multi-user.target' : '',
    Before: linked ? list('multi-user.target', 'shutdown.target') : 'shutdown.target',
    After: list('network-online.target', ...(dropin === null ? [] : ['-.mount']), 'sysinit.target', 'system.slice', 'basic.target'),
    LoadState: 'loaded', ActiveState: live ? 'active' : 'inactive', SubState: live ? 'running' : 'dead',
    FragmentPath: '/etc/systemd/system/gjc-remote-daemon@.service',
    DropInPaths: [...(dropin === null ? [] : [`/etc/systemd/system/${UNIT}.d/50-gjc-release.conf`]), ...foreign].join(' '),
    UnitFileState: linked ? 'enabled' : 'disabled',
    NeedDaemonReload: state.held ?? (live && (dropin !== disk.dropin || foreign.join() !== disk.foreign.join()) ? 'yes' : 'no'),
    ConditionResult: live ? 'yes' : 'no', AssertResult: live ? 'yes' : 'no',
    InvocationID: live || state.retained ? invocationId : '',
  };
}
