// Read the installed service's CONTROL state once, after G1 and before the
// observer seals it. Runs as the management account (UID 1000) with the signed
// addon of the installed rc.15 release, holding the three service locks shared,
// so no controller can change the state while it is read. It writes nothing.
//
// stdout is one canonical bundle: `snapshot` feeds the observer's G1 anchor;
// `session` holds the exact identities a successor session must reopen.
// The administrator pins both digests and this file's own SHA-256.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalJsonBytes, parseCanonicalJsonBytes, utf8Compare } from '../shared/strict-json.js';
import { validateLinuxSuccessorG1Snapshot } from './collect-linux-successor-anchor.mjs';
import { CONTROL, FIRST_INSTALL_FIXED, JSON_LIMITS } from './linux-first-install-snapshot.mjs';
import { assertPinnedRuntime, protectedFile } from './linux-successor-entrypoint.mjs';
import { LINUX_SUCCESSOR_JOURNAL_RANGE_DAEMON_UNIT as UNIT } from './linux-successor-journal-range.mjs';

const ENTRYPOINT = '/opt/gjc-successor/management/scripts/collect-linux-successor-snapshot.mjs';
const NATIVE = `/opt/gjc-remote/releases/${FIRST_INSTALL_FIXED.archiveSha256}/native-control/src/index.js`;
const SERVICE_KEY = UNIT.slice('gjc-remote-daemon@'.length, -'.service'.length);
const ROLES = Object.fromEntries(Object.entries({ management: 1000, bot: 999, recovery: 995, daemon: 997, system: 0 })
  .map(([role, uid]) => [role, { kind: 'uid', value: `uid:${uid}` }]));
const ROOT_WITNESS = '/var/lib/gjc-remote/.gjc-service-control-root.v1';
// Everything the collector may call. It opens only with `read-existing` and locks
// only with `shared-existing`; in those modes none of these changes the store.
const READS = ['open_service_root', 'acquire_service_lock', 'open_service_directory', 'list_service_directory',
  'read_service_file', 'read_file_facts_no_follow', 'verify_exact_service_acl', 'close_service_handle'];
const RECORD_BYTES = 16 << 20;
const ENTRIES = 1024;
const BOOTTIME = 'from time import clock_gettime_ns, CLOCK_BOOTTIME; print(clock_gettime_ns(CLOCK_BOOTTIME))';

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

function check(condition) {
  if (!condition) throw new Error('LINUX_SUCCESSOR_SNAPSHOT_REFUSED');
}

// The native store names a service lock by length-framed SHA-256.
function serviceLockName(serviceKey) {
  const digest = createHash('sha256');
  for (const field of ['gjc-remote/service-lock-name/v1', serviceKey]) {
    const length = Buffer.alloc(8);
    length.writeBigUInt64BE(BigInt(Buffer.byteLength(field)));
    digest.update(length).update(field);
  }
  return `service-${digest.digest('hex')}`;
}

// The bytes the native store wrote into a lock's witness for this exact lock.
function lockWitnessSha256(binding, scope, serviceKey, lock) {
  const { profile, device, inode, mode, owner, securitySha256 } = lock;
  return sha256(['GJC_REMOTE_SERVICE_LOCK_V1', binding.rootNonce, binding.rolesFingerprint, scope, serviceKey ?? '',
    [profile, device, inode, mode, owner, securitySha256].join(':'), ''].join('\n'));
}

// Handles close in reverse order: directories, then the locks, then the root.
function withHandles(native, use) {
  const handles = [];
  let failure = null;
  let value;
  try {
    value = use((opened) => {
      check(opened !== null);
      handles.push(opened.handle);
      check(opened.writes === 0);
      return opened;
    });
  } catch (error) { failure = { error }; }
  for (const handle of handles.reverse()) {
    try { native.close_service_handle(handle); } catch (error) { failure ??= { error }; }
  }
  if (failure) throw failure.error;
  return value;
}

/** Read every record of the first installation under one set of shared locks. */
export function collectLinuxSuccessorSnapshot({ native, serviceKey, bootId, actor, readBootNs }) {
  return withHandles(native, (keep) => {
    const witness = (path, expectedSha256 = null) => {
      const facts = native.read_file_facts_no_follow(path, RECORD_BYTES);
      check(facts !== null && (expectedSha256 === null || facts.sha256 === expectedSha256) &&
        native.verify_exact_service_acl(path, 'service-control-file') === true);
      const { device, inode, mode, owner, securitySha256 } = facts;
      return { profile: 'service-control-file', kind: 'linux-service-object-v1', device, inode, mode, owner, securitySha256 };
    };
    const root = keep(native.open_service_root('control', 'read-existing'));
    const binding = root.rootBinding;
    const locks = {};
    let artifactLock = null;
    for (const [scope, key, name] of [['artifact', null, 'artifact'], ['shared-template', null, 'shared-template'],
      ['service-key', serviceKey, serviceLockName(serviceKey)]]) {
      const held = keep(native.acquire_service_lock(root.handle, scope, key, 'shared-existing'));
      artifactLock ??= held.handle;
      locks[scope] = { lock: held.identity, witness: witness(`${CONTROL}/.gjc-service-lock-${name}.v1`,
        lockWitnessSha256(binding, scope, key, held.identity)) };
    }
    const rootWitness = witness(ROOT_WITNESS);
    const atBootNs = readBootNs();

    const directory = (parent, name, identity) => {
      check(identity !== undefined);
      const { handle } = keep(native.open_service_directory(parent.handle, name, 'read-existing', identity, artifactLock));
      const listing = native.list_service_directory(handle, ENTRIES, artifactLock);
      check(listing.writes === 0);
      return { path: `${parent.path}/${name}`, handle, identity,
        entries: new Map(listing.entries.map((entry) => [entry.name, entry.identity])) };
    };
    const child = (parent, name) => directory(parent, name, parent.entries.get(name));
    const record = (parent, name) => {
      const file = native.read_service_file(parent.handle, name, RECORD_BYTES);
      check(file !== null && file.writes === 0);
      return { path: `${parent.path}/${name}`, facts: file.facts, value: parseCanonicalJsonBytes(file.bytes, JSON_LIMITS) };
    };
    const namespace = (name) => directory({ path: CONTROL, handle: root.handle }, name, binding.directoryIdentities[name]);

    const manifest = child(namespace('manifest'), serviceKey);
    const transaction = child(namespace('transaction'), serviceKey);
    const reference = namespace('reference');
    const floor = namespace('floor');
    const history = child(floor, 'history');
    const records = {
      manifest: record(manifest, 'current.json'),
      resource: record(manifest, 'current-resource.json'),
      startup: record(manifest, 'startup.json'),
      references: record(reference, `${serviceKey}.json`),
      journalHead: record(transaction, 'head.json'),
      applicationFloor: record(floor, 'application-linux-x64.json'),
      applicationWitness: record(floor, 'application-linux-x64.witness.json'),
      registration: record(floor, 'store-registration.json'),
      incarnation: record(history, 'registration-incarnation.json'),
    };
    const names = (parent, except) => [...parent.entries.keys()].filter((name) => name !== except).sort(utf8Compare);
    const historyEntries = names(history, 'registration-incarnation.json').map((name) => {
      const entry = child(history, name);
      check(names(entry).every((file) => file === 'state.json' || file === 'intent.json'));
      return { path: entry.path, identity: entry.identity, state: record(entry, 'state.json'),
        ...(entry.entries.has('intent.json') ? { intent: record(entry, 'intent.json') } : {}) };
    });
    const journalEntries = names(transaction, 'head.json').map((name) => record(transaction, name));
    const absences = [[manifest, 'previous.json'], [manifest, 'previous-resource.json'],
      [namespace('manual'), serviceKey], [namespace('tombstone'), serviceKey]].map(([parent, name]) => {
      check(!parent.entries.has(name));
      return { path: `${parent.path}/${name}`, parentPath: parent.path, parentIdentity: parent.identity, missingSegments: [name] };
    }).sort((left, right) => utf8Compare(left.path, right.path));

    return {
      snapshot: { atBootNs, bootId, actor, controlRootIdentity: binding.identity, records,
        history: { path: history.path, identity: history.identity, entries: historyEntries }, journalEntries, absences },
      session: {
        origin: {
          bindingFingerprint: binding.bindingFingerprint,
          rootWitness,
          history: history.identity,
          registration: floor.entries.get('store-registration.json'),
          registrationSha256: records.registration.facts.sha256,
          incarnation: history.entries.get('registration-incarnation.json'),
          incarnationSha256: records.incarnation.facts.sha256,
        },
        locks,
      },
    };
  });
}

function readActor(codeSha256) {
  const status = readFileSync('/proc/self/status', 'ascii');
  check(['CapInh', 'CapPrm', 'CapEff', 'CapAmb'].every((name) => new RegExp(`^${name}:\\t0{16}$`, 'm').test(status)) &&
    /^TracerPid:\t0$/m.test(status));
  return { uid: process.getuid(), codeSha256, capabilities: 'none', tracing: false };
}

function readBootNs() {
  const result = spawnSync('/usr/bin/python3', ['-I', '-S', '-c', BOOTTIME], {
    cwd: '/', env: { LC_ALL: 'C' }, stdio: ['ignore', 'pipe', 'pipe'], timeout: 5000, maxBuffer: 4096 });
  const value = result.stdout?.toString('ascii').trim();
  check(result.status === 0 && result.stderr.length === 0 && /^[1-9][0-9]{0,19}$/.test(value));
  return value;
}

async function run() {
  assertPinnedRuntime({ entrypoint: ENTRYPOINT, url: import.meta.url, uid: 1000, gid: 1000, groups: [1000] });
  const collectorSha256 = sha256(readFileSync(ENTRYPOINT));
  const bootId = readFileSync('/proc/sys/kernel/random/boot_id', 'ascii').trim();
  protectedFile(NATIVE);
  const { createServiceNative } = await import(NATIVE);
  const service = createServiceNative({ roles: ROLES });
  const native = Object.freeze(Object.fromEntries(READS.map((name) => [name, service[name]])));
  const { snapshot, session } = collectLinuxSuccessorSnapshot({ native,
    serviceKey: SERVICE_KEY, bootId, actor: readActor(collectorSha256), readBootNs });
  validateLinuxSuccessorG1Snapshot(snapshot, { bootId, collectorSha256 });
  const artifact = (value) => {
    const bytes = canonicalJsonBytes(value, JSON_LIMITS);
    return { sha256: sha256(bytes), bytesBase64: bytes.toString('base64') };
  };
  process.stdout.write(canonicalJsonBytes({ schemaVersion: 1, kind: 'gjc-linux-successor-snapshot-collection',
    collectorSha256, serviceControlWrites: 0, snapshot: artifact(snapshot), session: artifact(session) }, JSON_LIMITS));
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { await run(); } catch (error) {
    process.stderr.write(`${JSON.stringify({ kind: 'gjc-linux-successor-snapshot-refusal',
      code: typeof error?.code === 'string' ? error.code : 'LINUX_SUCCESSOR_SNAPSHOT_REFUSED',
      operation: typeof error?.operation === 'string' ? error.operation : null })}\n`);
    process.exitCode = 2;
  }
}
