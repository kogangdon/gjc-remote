import { spawnSync } from 'node:child_process';
import { statSync } from 'node:fs';
import { canonicalJsonBytes, parseCanonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { CONTROLLER_ROOT, FIRST_INSTALL_KEY, FIRST_INSTALL_NETWORK } from './service-linux-first-install-scope.js';
import { installRefusal } from './service-linux-first-install-config.js';

const collector = `${CONTROLLER_ROOT}/native-control/scripts/observe-linux-first-install-process.mjs`;
const limits = { maxBytes: 16384, maxDepth: 10, maxNodes: 512 };
const isId = n => Number.isSafeInteger(n) && n > 0 && n <= 0x7fffffff;
function deny() { throw installRefusal('SERVICE_PENDING'); }
function capture(role, uid, gid, pid, socket, signal) {
  if (signal?.aborted || !isId(uid) || !isId(gid) || !isId(pid)) deny();
  // Drop all capabilities and supplementary groups BEFORE the collector's
  // interpreter. Root never reads the other UID's /proc files on its behalf.
  const run = spawnSync('/usr/bin/setpriv', [`--reuid=${uid}`, `--regid=${gid}`, '--clear-groups',
    '--no-new-privs','--bounding-set=-all','--inh-caps=-all','--ambient-caps=-all','--',
    `${CONTROLLER_ROOT}/runtime/bin/node`, collector], { cwd:'/', shell:false, env:{ LANG:'C', LC_ALL:'C', PATH:'/usr/bin:/bin', TZ:'UTC' },
    input:canonicalJsonBytes({ kind:'gjc-first-install-process-observation/v1', role, expectedUid:uid, pid, socket }),
    timeout:1500, maxBuffer:limits.maxBytes, killSignal:'SIGKILL' });
  if (run.error || run.status !== 0 || run.signal !== null || !Buffer.isBuffer(run.stderr) || run.stderr.length || signal?.aborted) deny();
  let facts;
  try { facts = parseCanonicalJsonBytes(run.stdout,limits); } catch { deny(); }
  if (facts.pid !== pid || facts.uid !== uid || facts.gid !== gid || facts.collectorUid !== uid ||
      !Array.isArray(facts.groups) || facts.groups.some(g => g !== gid)) deny();
  // Correlate against the guest's system manager, not an arbitrary caller
  // network. A role-dropped collector checks private topology separately.
  const guest = statSync('/proc/1/ns/net', { bigint: true });
  const self = statSync('/proc/self/ns/net', { bigint: true });
  if (guest.dev !== self.dev || guest.ino !== self.ino ||
      !namespaceMatchesProfile(FIRST_INSTALL_NETWORK, facts.netns, guest)) deny();
  return facts;
}

export function namespaceMatchesProfile(profile, observed, guest) {
  if (typeof observed?.device !== 'string' || !/^[0-9]+$/.test(observed.device) ||
      typeof observed.inode !== 'string' || !/^[1-9][0-9]*$/.test(observed.inode) ||
      typeof guest?.dev !== 'bigint' || typeof guest.ino !== 'bigint' || guest.ino <= 0n) return false;
  const shared = observed.device === String(guest.dev) && observed.inode === String(guest.ino);
  return profile === 'systemd-private' ? !shared : profile === 'guest-loopback' && shared;
}

// All inputs are deployment-owned; no process/UID/path selector on the public
// CLI. Probe-only subprocesses are synchronously reaped, and this owner never
// signals the daemon, changes namespace membership, or stops the peer.
export function createLinuxFirstInstallWitnessTransport({peerProcess,peerGid,daemonGid}) {
  if (!isId(peerProcess?.pid) || !isId(peerGid) || !isId(daemonGid)) deny();
  const fixed = Object.freeze({ pid:peerProcess.pid, startTime:peerProcess.startTime, bootId:peerProcess.bootId,
    digest:peerProcess.executableSha256, device:peerProcess.netns?.device, inode:peerProcess.netns?.inode });
  let opened = false;
  return Object.freeze({ open({binding, info}) {
    if (opened || process.platform !== 'linux' || process.arch !== 'x64' || process.geteuid() !== 0 || process.getuid() !== 0 ||
        binding.serviceKey !== FIRST_INSTALL_KEY || typeof info?.captureTrialEvidence !== 'function') deny();
    opened = true;
    const peerIdentity = capture('peer',binding.peerUid,peerGid,fixed.pid,null);
    if (peerIdentity.startTime !== fixed.startTime || peerIdentity.bootId !== fixed.bootId || peerIdentity.image?.sha256 !== fixed.digest ||
        peerIdentity.netns.device !== fixed.device || peerIdentity.netns.inode !== fixed.inode) deny();
    let closed = false;
    return Object.freeze({ peerIdentity,
      captureTrialEvidence(trial, query) {
        if (closed || query?.signal?.aborted) deny();
        return info.captureTrialEvidence(trial,query);
      },
      captureSocketEvidence({pid, expectedUid, socket, signal}) {
        if (closed || `uid:${expectedUid}` !== binding.roles.daemon.value) deny();
        if (socket !== null && (socket?.localAddress !== '127.0.0.1' || socket.remoteAddress !== '127.0.0.1' ||
            socket.remotePort !== 13791)) deny();
        const daemon = capture('daemon', expectedUid, daemonGid, pid, socket, signal);
        if (daemon.netns.device !== fixed.device || daemon.netns.inode !== fixed.inode) deny();
        return daemon;
      },
      close() { closed=true; },
    });
  } });
}
