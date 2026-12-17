// Installed, read-only, same-UID collector. No shell, privileged fallback,
// credential input, signal delivery, or selectable executable is available.
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { canonicalJsonBytes, parseCanonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { readLinuxInstallSocketEvidence } from '../src/service-linux-install-witness.js';
import { FIRST_INSTALL_KEY, CONTROLLER_ROOT } from '../src/service-linux-first-install-config.js';
import { FIRST_INSTALL_NETWORK } from '../src/service-linux-first-install-network.js';
const limits = Object.freeze({ maxBytes: 4096, maxDepth: 6, maxNodes: 40 });
const daemonGroup = `/sys/fs/cgroup/system.slice/gjc-remote-daemon@${FIRST_INSTALL_KEY}.service`;
const peerGroup = '/sys/fs/cgroup/system.slice/gjc-first-install-registry.service';
function invalid() { throw new Error('first-install process observation refused'); }
async function procText(path, maximum) {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const buffer = Buffer.alloc(maximum + 1);
    let used = 0;
    while (used < buffer.length) {
      const {bytesRead} = await handle.read(buffer, used, buffer.length - used, null);
      if (!bytesRead) break;
      used += bytesRead;
    }
    if (used > maximum) invalid();
    return buffer.toString('utf8', 0, used);
  } finally { await handle.close(); }
}
async function topology(pid) {
  if (FIRST_INSTALL_NETWORK === 'guest-loopback') return;
  if (FIRST_INSTALL_NETWORK !== 'systemd-private') invalid();
  const path = `/proc/${pid}/net`;
  const net = await procText(`${path}/dev`, 4096);
  if (net.trimEnd().split('\n').slice(2).map(line => line.split(':')[0].trim()).join(',') !== 'lo') invalid();
  const routes = await procText(`${path}/route`, 16384);
  if (routes.trimEnd().split('\n').slice(1).some(line => line.trim().split(/\s+/)[0] !== 'lo')) invalid();
  const ipv6 = await procText(`${path}/ipv6_route`, 16384);
  if (ipv6.trimEnd().split('\n').filter(Boolean).some(line => line.trim().split(/\s+/).at(-1) !== 'lo')) invalid();
}
export async function collectFirstInstallProcess(input) {
  if (process.platform !== 'linux' || process.arch !== 'x64' || process.geteuid() === 0 || process.getuid() !== process.geteuid() ||
      process.getgid() !== process.getegid() || process.getgroups().some(gid => gid !== process.getgid())) invalid();
  const r = parseCanonicalJsonBytes(input, limits);
  if (Object.keys(r).sort().join(',') !== 'expectedUid,kind,pid,role,socket' || r.kind !== 'gjc-first-install-process-observation/v1' ||
      r.expectedUid !== process.getuid() || !['daemon','peer'].includes(r.role) || !Number.isSafeInteger(r.pid) || r.pid < 1 || r.pid > 0x7fffffff ||
      (r.role === 'peer' && r.socket !== null)) invalid();
  const caps = await procText('/proc/self/status',32768);
  if (!/^NoNewPrivs:\s*1$/m.test(caps) || !['Inh','Prm','Eff','Amb'].every(s => new RegExp(`^Cap${s}:\\s*0+$`,'m').test(caps))) invalid();
  const cgroup = r.role === 'daemon' ? daemonGroup : peerGroup;
  if ((await procText(`/proc/${r.pid}/cgroup`, 4096)).trim() !== `0::${cgroup.slice('/sys/fs/cgroup'.length)}`) invalid();
  await topology(r.pid);
  const evidence = await readLinuxInstallSocketEvidence({ pid:r.pid,expectedUid:r.expectedUid,socket:r.socket });
  if (evidence.cgroup.path !== cgroup || evidence.executable !== `${CONTROLLER_ROOT}/runtime/bin/${r.role === 'daemon' ? 'bun' : 'node'}`) invalid();
  await topology(r.pid);
  return evidence;
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    if (process.argv.length !== 2 || process.execArgv.length !== 0 || process.stdin.isTTY) invalid();
    const chunks=[]; let length=0;
    for await (const part of process.stdin) { length+=part.length; if (length>limits.maxBytes) invalid(); chunks.push(part); }
    const receipt=await collectFirstInstallProcess(Buffer.concat(chunks));
    process.stdout.write(canonicalJsonBytes(receipt));
  } catch { process.exitCode=1; }
}
