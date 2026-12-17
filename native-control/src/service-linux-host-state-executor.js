import { spawnSync } from 'node:child_process';
import { canonicalJsonBytes, parseCanonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { installRefusal } from './service-linux-first-install-config.js';

// Post-admission only. The store wrapper, not stdin or a command flag, owns
// the CONTROL binding. The generation ELF, empty argv and environment are fixed. A
// possible mutation without a verified terminal reply is ambiguous even if
// the OS reports the helper terminated and the pipe closed.
export function runFixedLinuxHostStateHelper(controlRoot) {
  if (process.platform !== 'linux' || process.arch !== 'x64' || process.getuid() !== 0 || process.geteuid() !== 0 ||
      controlRoot?.platform !== 'linux' || controlRoot.path !== '/var/lib/gjc-remote/service-control') throw installRefusal();
  const input = canonicalJsonBytes({ schemaVersion: 1, controlRoot });
  if (input.length > 16384) throw installRefusal('SERVICE_INVALID');
  const result = spawnSync('/opt/gjc-first-install/g003-first-install-v1/controller/native-control/build/Release/service-host-state', [], {
    cwd:'/',shell:false,env:{PATH:'/usr/bin:/bin',LANG:'C',LC_ALL:'C'},input,timeout:10000,killSignal:'SIGKILL',maxBuffer:4096,
  });
  let reply;
  if (Buffer.isBuffer(result.stdout) && result.stdout.length >= 2 && result.stdout.at(-1) === 10) {
    try { reply = parseCanonicalJsonBytes(result.stdout.subarray(0,-1), {maxBytes:4096,maxDepth:8,maxNodes:128}); } catch { /* Unverified reply. */ }
  }
  const lower = Number.isSafeInteger(reply?.writes) && reply.writes >= 0 ? reply.writes : 0;
  if (result.error || result.signal !== null || !Buffer.isBuffer(result.stderr) || result.stderr.length !== 0 ||
      !reply || !((reply.status === 'prepared' && result.status === 0) || (reply.status === 'refused' && result.status === 1))) {
    throw installRefusal('SERVICE_IO_FAILED',lower,true);
  }
  return reply; // The owner independently validates the full exact private schema.
}
