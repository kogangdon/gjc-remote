// Post-admission only: the fixed, independently protected installation supplies
// the bound native facade and observers. There is no root escalation here.
import { constants, openSync, closeSync, fstatSync, readSync, writeSync, lstatSync, realpathSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname } from 'node:path';
import { types } from 'node:util';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { createLinuxInstallStoreInternal, observeServiceCleanupOutcomeInternal } from './service-store.js';
import { createServiceLifecycle } from './service-lifecycle.js';
import { createLinuxPackageAcquisitionInternal } from './service-acquisition.js';
import { LINUX_PACKAGE_PROFILE } from '@gjc-remote/shared/service-lifecycle-envelope';
import { createLinuxFirstInstallController, linuxServiceResourceFingerprint } from './service-linux.js';
import {
  FIRST_INSTALL_MANIFEST, verifyLinuxFirstInstallCandidate,
  closeLinuxFirstInstallCandidate,
} from './service-linux-install-candidate.js';
import { bindLinuxFirstInstallRequest, CONTROLLER_ROOT, FIRST_INSTALL_ENV, installRefusal, verifyFirstInstallEnvironment } from './service-linux-first-install-config.js';

const validCount = (n) => Number.isSafeInteger(n) && n >= 0;
function fields(value, keys) {
  if (!value || types.isProxy(value) || Object.getPrototypeOf(value) !== Object.prototype || Reflect.ownKeys(value).length !== keys.length) throw installRefusal('SERVICE_UNSUPPORTED');
  const obj = {};
  for (const key of keys) {
    const field = Object.getOwnPropertyDescriptor(value, key);
    if (!field?.enumerable || !Object.hasOwn(field, 'value')) throw installRefusal('SERVICE_UNSUPPORTED');
    obj[key] = field.value;
  }
  return obj;
}
function sameFile(a, b) {
  return ['dev','ino','mode','size','uid','gid','nlink','mtimeNs','ctimeNs'].every((k) => a[k] === b[k]);
}
function checkInstallProcess() {
  const permitted = { PATH: `${CONTROLLER_ROOT}/runtime/bin:${CONTROLLER_ROOT}/node_modules/.bin`,
    HOME: '/nonexistent', LANG: 'C', LC_ALL: 'C', TZ: 'UTC' };
  if (process.cwd() !== '/' || process.execArgv.length !== 0 || process.getgroups().some((gid) => gid !== 0) ||
      process.getgid() !== 0 || process.getegid() !== 0 || process.argv.length !== 3 || process.argv[2] !== 'install' ||
      Object.keys(process.env).some((key) => !Object.hasOwn(permitted,key) || process.env[key] !== permitted[key]) ||
      process.env.PATH !== permitted.PATH || realpathSync(process.execPath) !== `${CONTROLLER_ROOT}/runtime/bin/node` ||
      realpathSync(process.argv[1]) !== `${CONTROLLER_ROOT}/native-control/src/service-entrypoint.js`) throw installRefusal();
}
// Supplement the administrator's lifetime protection; post-start stat/hash
// alone is not a trusted loader. Only fixed generation/setup paths enter here.
function withFile(path, mode, limit, read) {
  for (let parent = dirname(path); ; parent = dirname(parent)) {
    const dir = lstatSync(parent, { bigint: true });
    if (!dir.isDirectory() || dir.uid !== 0n || (dir.mode & 0o022n) !== 0n) throw installRefusal();
    if (parent === '/') break;
  }
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = fstatSync(fd, { bigint: true });
    if (!before.isFile() || before.nlink !== 1n || before.uid !== 0n || before.gid !== 0n ||
        !mode(before.mode & 0o7777n) || before.size < 1n || before.size > BigInt(limit)) throw installRefusal();
    const value = read(fd, Number(before.size), before);
    if (!sameFile(before, fstatSync(fd, { bigint: true })) || !sameFile(before, lstatSync(path, { bigint: true }))) throw installRefusal('SERVICE_STALE');
    return value;
  } finally { try { closeSync(fd); } catch { throw installRefusal('SERVICE_IO_FAILED', 0, true); } }
}
function verifyEnvironmentAndRuntime(binding, expected = null) {
  const environment = withFile(FIRST_INSTALL_ENV, (mode) => mode === 0o600n, 4096, (fd, size, stat) => {
    const buf = Buffer.alloc(size);
    try {
      if (readSync(fd,buf,0,size,0) !== size) throw installRefusal();
      verifyFirstInstallEnvironment(buf,binding);
      return stat;
    } finally { buf.fill(0); }
  });
  const { image, runtime } = withFile(binding.configuration.runtimePath, (mode) => mode === 0o555n || mode === 0o755n, 512 * 1024 * 1024, (fd, size, stat) => {
    const chunk = Buffer.allocUnsafe(65536), hasher = createHash('sha256'); let i = 0;
    while (i < size) {
      const n = readSync(fd, chunk, 0, Math.min(chunk.length, size-i), i);
      if (n === 0) throw installRefusal();
      hasher.update(chunk.subarray(0,n)); i += n;
    }
    return { runtime: stat, image: Object.freeze({ device:String(stat.dev),inode:String(stat.ino),size:String(stat.size),
      mode:Number(stat.mode),uid:Number(stat.uid),gid:Number(stat.gid),sha256:hasher.digest('hex') }) };
  });
  if (image.sha256 !== binding.runtimeSha256 || (expected &&
      (!sameFile(environment, expected.environment) || !sameFile(runtime, expected.runtime)))) {
    throw installRefusal('SERVICE_STALE');
  }
  return { image, runtime, environment };
}

// Only fixed predicate names can cross the private diagnostic boundary. Do not
// serialize the caught exception, observed manager values or application data.
const trialLabels = new Set([
  ...['invocation-missing', 'policy-invalid', 'policy-normalization', 'substate', 'slice', 'control-group',
    'reload', 'timestamp-invalid', 'timestamp-before', 'timestamp-after', 'process-shape', 'process-state',
    'process-facts', 'process-time'].map((key) => `start.${key}`),
  ...['Type', 'User', 'UID', 'Slice', 'FragmentPath', 'DropInPaths', 'EnvironmentFiles', 'WorkingDirectory',
    'Environment', 'ExecStart', 'Restart', 'RestartUSec', 'KillSignal', 'KillMode', 'TimeoutStopUSec', 'UMask',
    'StartLimitIntervalUSec', 'StartLimitBurst', 'Description', 'SyslogIdentifier', 'Conditions', 'Asserts',
    'ConditionResult', 'AssertResult', 'RefuseManualStart', 'NeedDaemonReload', 'After', 'Wants', 'Before',
    'Requires', 'Requisite', 'BindsTo', 'PartOf', 'Conflicts', 'WantedBy'].map((key) => `start.policy-${key}`),
  ...['start', 'startup', 'final'].flatMap((phase) => ['process-absent', 'cgroup-absent', 'cgroup-shape',
    'cgroup-identity', 'cgroup-main', 'cgroup-state', 'cgroup-members', 'tree-shape', 'tree-fingerprint',
    'tree-members', 'tree-root'].map((key) => `${phase}.${key}`)),
  ...['startup', 'final'].flatMap((phase) => ['invocation', 'pid', 'process-start', 'executable', 'owner',
    'boot', 'cgroup-tree'].map((key) => `${phase}.${key}`)),
  ...['cursor', 'context', 'boundary', 'clock', 'empty', 'truncated', 'identity', 'replay', 'time',
    'order', 'prefix'].map((key) => `journal.${key}`),
]);

function reportTrialFailure(serviceController) {
  try {
    const label = serviceController?.firstInstallTrialDiagnostic();
    if (!trialLabels.has(label)) return;
    // The operator owns the redirection. Never create/open a diagnostic path
    // or send to a terminal, pipe, other file or aliased receipt descriptor.
    for (const path of ['/root', '/root/gjc-measure']) {
      const dir = lstatSync(path, { bigint: true });
      if (!dir.isDirectory() || dir.uid !== 0n || dir.gid !== 0n || (dir.mode & 0o7022n) !== 0n) return;
    }
    const log = fstatSync(2, { bigint: true });
    if (!log.isFile() || log.mode !== 0o100600n || log.uid !== 0n || log.gid !== 0n ||
        log.nlink !== 1n || log.size !== 0n) return;
    for (const fd of [0, 1]) {
      const other = fstatSync(fd, { bigint: true });
      if (log.dev === other.dev && log.ino === other.ino) return;
    }
    if (!sameFile(log, lstatSync('/root/gjc-measure/install-errors.log', { bigint: true }))) return;
    // One attempt, never retry a short write. Only a complete LF-terminated
    // line has diagnostic meaning; neither success nor failure is authority.
    writeSync(2, `SERVICE_TRIAL_NOT_OBSERVED ${label}\n`);
  } catch { /* Diagnostics cannot replace the settled failure. */ }
}

export function createLinuxFirstInstallHost({ installation, context }) {
  if (process.platform !== 'linux' || process.arch !== 'x64' || process.getuid() !== 0 || process.geteuid() !== 0 ||
      context.platform !== 'linux' || context.architecture !== 'x64' || context.operation !== 'install') throw installRefusal('SERVICE_UNSUPPORTED');
  checkInstallProcess();
  const authority = fields(installation, ['binding','native','installSession','compatibility','witness','prepareHostState']);
  let binding;
  try { binding = bindLinuxFirstInstallRequest(authority.binding, context.request); } catch { throw installRefusal(); }
  const acceptedRequest = canonicalJsonBytes(context.request);
  const { native, compatibility, witness, prepareHostState } = authority;
  if (typeof compatibility?.verifyPublicationProtectionPrerequisite !== 'function' ||
      typeof compatibility.verifyCandidate !== 'function' || typeof compatibility.verifyPublished !== 'function' ||
      typeof compatibility.revalidate !== 'function' ||
      typeof witness?.arm !== 'function' || typeof witness.observeApplication !== 'function' || typeof witness.revalidate !== 'function' ||
      typeof witness.close !== 'function' || typeof prepareHostState?.prepare !== 'function') throw installRefusal('SERVICE_UNSUPPORTED');
  let used = false;
  return Object.freeze({ async install(request) {
    if (used || context.request !== request) throw installRefusal();
    used = true;
    let writes = 0, ambiguous = false, invoked = false, lifecycleWrites = 0, result, primary, observation, candidate, serviceController;
    const checkpoint = () => { if (context.signal?.aborted) throw installRefusal('SERVICE_ABORTED'); };
    try {
      if (!acceptedRequest.equals(canonicalJsonBytes(request))) throw installRefusal('SERVICE_STALE');
      checkpoint();
      const launchInputs = verifyEnvironmentAndRuntime(binding);
      // A live image alone does not prove what systemd will open for restart.
      const recheckLaunchInputs = () => {
        checkpoint();
        const { image } = verifyEnvironmentAndRuntime(binding, launchInputs);
        checkpoint();
        return image;
      };
      candidate = await verifyLinuxFirstInstallCandidate(binding.source, context.signal);
      checkpoint();
      await compatibility.verifyPublicationProtectionPrerequisite({ candidate, binding });
      checkpoint();
      const { createLinuxFirstInstallInvoke } = await import('./service-linux-install-command.js');
      checkpoint();
      const invoke = createLinuxFirstInstallInvoke({generation:binding.generation,target:binding.target});
      let serviceControllerSession, hostState;
      const store = createLinuxInstallStoreInternal({
        native, roles: binding.roles, target: binding.target, platform: 'linux', architecture: 'x64',
      }, authority.installSession, Object.freeze({
        candidate, compatibility, binding, request, checkpoint,
        preparedState(session) {
          if (!hostState || session !== serviceControllerSession) throw installRefusal('SERVICE_STALE');
          return hostState;
        },
      }));
      const serviceControllerFor = ({ session, locks, release }) => {
        if (!release || release.applicationManifestFingerprint !== FIRST_INSTALL_MANIFEST || session.serviceKey !== binding.serviceKey ||
            (serviceControllerSession && session !== serviceControllerSession)) throw installRefusal('SERVICE_SCOPE_MISMATCH');
        if (!serviceController) {
          serviceControllerSession = session;
          serviceController = createLinuxFirstInstallController({ native,session,locks,invoke,roles:binding.roles,configuration:binding.configuration,
            clock:undefined,sleep:undefined,templates:undefined }, checkpoint);
        }
        return serviceController;
      };
      const life = createServiceLifecycle({ native,store,platform:'linux',architecture:'x64',
        acquisition: ({session}) => createLinuxPackageAcquisitionInternal({session,native,source:binding.source}, candidate),
        createServiceController: serviceControllerFor,
        planResource({session,release}) { checkpoint(); return serviceControllerFor({session,release,locks:session.handoffServiceControllerLocks()}).planFirstInstallResource(release); },
        async compatibility({session,release}) {
          checkpoint(); if (release.applicationManifestFingerprint !== candidate.manifest.manifestFingerprint) throw installRefusal('SERVICE_SCOPE_MISMATCH');
          // The lifecycle owns the guarded service controller and has obtained the initial
          // manager/native absence evidence before calling this hook.
          if (serviceControllerSession !== session) throw installRefusal('SERVICE_STALE');
          checkpoint();
          try {
            hostState = prepareHostState.prepare(session);
            if (!validCount(hostState?.writes) || hostState.writes === 0 || hostState.ambiguous !== false) throw installRefusal('SERVICE_IO_FAILED', validCount(hostState?.writes) ? hostState.writes : 0, true);
            writes = hostState.writes;
          } catch (e) { writes = validCount(e?.writes) ? e.writes : 0; ambiguous = e?.ambiguous !== false || !validCount(e?.writes); throw e; }
          // The pinned inventory is enough to plan. SDK and native metadata
          // are authenticated during extraction, before publication intent.
          checkpoint();
        },
        firstInstallChecks: {
          evidenceProfile: LINUX_PACKAGE_PROFILE,
          checkpoint,
          async afterPublication(info) {
            checkpoint();
            await compatibility.verifyPublished({candidate,binding,...info});
            recheckLaunchInputs();
          },
          async armWitness(info) {
            checkpoint();
            await compatibility.revalidate();
            const daemonImage = recheckLaunchInputs();
            const restartArmedResourceFingerprint = linuxServiceResourceFingerprint({
              ...info.planned.final.resourceDescriptor, enablementLink: 'absent',
            });
            await witness.arm({ ...info, daemonImage, restartArmedResourceFingerprint,
              captureTrialEvidence(trial, query) {
                if (query?.signal?.aborted) throw installRefusal('SERVICE_ABORTED');
                return serviceController.captureFirstInstallTrialEvidence(trial, query.phase);
              } });
            checkpoint();
          },
          async revalidateWitness(trial,phase) {
            checkpoint();
            await compatibility.revalidate();
            recheckLaunchInputs();
            await witness.revalidate(trial,phase);
            checkpoint();
          },
          async revalidateCompatibility() {
            checkpoint();
            const verified = await compatibility.revalidate();
            recheckLaunchInputs();
            return verified;
          },
        },
        observeApplication: (trial) => { checkpoint(); return witness.observeApplication(trial); },
      });
      invoked = true;
      observation = observeServiceCleanupOutcomeInternal(life, () => life.install(request));
      result = await observation.run();
      if (!validCount(result?.writes)) throw installRefusal('SERVICE_IO_FAILED',0,true);
      lifecycleWrites = result.writes;
    } catch (e) {
      if (invoked && validCount(e?.writes)) lifecycleWrites = e.writes;
      ambiguous ||= e?.ambiguous === true || (invoked && !validCount(e?.writes));
      primary = installRefusal(typeof e?.code === 'string' && /^[A-Z][A-Z0-9_]{1,71}$/.test(e.code) ? e.code : 'SERVICE_IO_FAILED', 0, ambiguous);
    } finally {
      const evidence = observation?.evidence();
      if (evidence) {
        if (validCount(evidence.writes)) lifecycleWrites = Math.max(lifecycleWrites, evidence.writes);
        if (!validCount(evidence.writes) || evidence.cleanup?.blockedUnattempted > 0 || evidence.cleanup?.attemptedUnconfirmed > 0) {
          ambiguous = true;
          primary ??= installRefusal('SERVICE_MANUAL_CLEANUP');
        }
      } else if (result) {
        ambiguous = true;
        primary ??= installRefusal('SERVICE_MANUAL_CLEANUP');
      }
      if (candidate) {
        try { await closeLinuxFirstInstallCandidate(candidate); }
        catch { ambiguous = true; primary = installRefusal('SERVICE_MANUAL_CLEANUP'); }
      }
      try { await witness.close(); } catch { ambiguous = true; primary ??= installRefusal('SERVICE_MANUAL_CLEANUP'); }
    }
    const total = writes + lifecycleWrites;
    if (primary) reportTrialFailure(serviceController);
    if (!validCount(total)) throw installRefusal('SERVICE_MANUAL_CLEANUP', Math.max(writes,lifecycleWrites), true);
    if (primary) throw installRefusal(primary.code,total,ambiguous);
    return Object.freeze({...result,writes:total});
  } });
}
