// Static first-install projection only. systemd --test constructs initial jobs
// in this process; it does not contact PID 1, install a unit, or start a job.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, symlink, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderLinuxDaemonDropin } from '../native-control/src/service-linux.js';
import {
  FIRST_INSTALL_CONFIGURATION, FIRST_INSTALL_KEY, FIRST_INSTALL_NETWORK, renderFirstInstallNetworkTemplate,
} from '../native-control/src/service-linux-first-install-scope.js';
import { FIRST_INSTALL_ARCHIVE, FIRST_INSTALL_MANIFEST } from '../native-control/src/service-linux-install-candidate.js';

const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');
const templateName = 'gjc-remote-daemon@.service';
const unit = `gjc-remote-daemon@${FIRST_INSTALL_KEY}.service`;
const registry = 'gjc-first-install-registry.service';
const privateNetwork = FIRST_INSTALL_NETWORK === 'systemd-private';
const templateSource = new URL(`../native-control/src/systemd/${templateName}`, import.meta.url);

function loadedUnit(dump, name, fragment) {
  const parts = dump.split(`-> Unit ${name}:`);
  if (parts.length !== 2) throw new Error(`${name} not observed exactly once`);
  const lines = parts[1].split('-> Unit ',1)[0].split('\n').map(line => line.trim());
  if (!lines.includes('Unit Load State: loaded') || !lines.includes(`Fragment Path: ${fragment}`)) {
    throw new Error(`${name} fixture not loaded`);
  }
  return lines;
}

function verifiedEdges(lines, phase) {
  const peer = privateNetwork ? [registry] : [];
  const target = phase === 'enabled' ? ['multi-user.target'] : [];
  const expected = {
    After: ['-.mount', 'basic.target', ...peer, 'network-online.target', 'sysinit.target', 'system.slice', 'systemd-journald.socket'],
    Before: [...target, 'shutdown.target'],
    Requires: ['sysinit.target', 'system.slice'],
    Wants: ['network-online.target'],
    WantedBy: target,
    Conflicts: ['shutdown.target'],
    RequiredBy: [], Requisite: peer, PartOf: [], BindsTo: [], JoinsNamespaceOf: peer,
  };
  const edges = {};
  for (const [key, names] of Object.entries(expected)) {
    // systemd's dump may annotate each dependency with its origin mask.
    const observed = lines.filter(line => line.startsWith(`${key}: `))
      .map(line => line.slice(key.length + 2).replace(/ \([^()]*\)$/, '')).sort();
    if (observed.length !== names.length || observed.some((name, i) => name !== names[i])) {
      throw new Error(`${phase}: unexpected ${key} graph for ${FIRST_INSTALL_NETWORK}: ${observed.join(' ')}`);
    }
    edges[key] = observed;
  }
  return edges;
}

export async function inspectLinuxFirstInstallUnit() {
  if (process.platform !== 'linux' || process.arch !== 'x64' || process.getuid() === 0 || process.geteuid() !== process.getuid()) {
    throw new Error('nonroot Linux x64 inspector required');
  }
  const dir = await mkdtemp(join(tmpdir(),'gjc-offline-unit-'));
  try {
    const env = { PATH:'/usr/bin:/bin', HOME:dir, LC_ALL:'C', LANG:'C', TZ:'UTC', SYSTEMD_COLORS:'0', SYSTEMD_LOG_TARGET:'console',
      SYSTEMD_UNIT_PATH:`${dir}:/usr/lib/systemd/system`, SYSTEMD_GENERATOR_PATH:'' };
    const run = (args) => {
      const p = spawnSync('/usr/lib/systemd/systemd',args,{cwd:'/',env,encoding:'utf8',timeout:30000,maxBuffer:16*1024*1024});
      if (p.error || p.signal || p.status !== 0) throw new Error('offline manager could not resolve initial transaction');
      return p.stdout;
    };
    const manager = run(['--version']).split('\n')[0];
    if (!/^systemd 255(?:\.|\s|$)/.test(manager)) throw new Error('systemd 255 required');
    const original = await readFile(templateSource);
    const template = renderFirstInstallNetworkTemplate(original);
    await writeFile(join(dir,templateName),template,{flag:'wx'});
    const fixture = `[Unit]\nDescription=Offline registry fixture\n[Service]\nUser=gjc-bot\nPrivateNetwork=${privateNetwork ? 'yes' : 'no'}\nExecStart=/usr/bin/false\n`;
    await writeFile(join(dir,registry),fixture,{flag:'wx'});
    const dropin = join(dir,`${unit}.d`,'50-gjc-release.conf');
    await mkdir(join(dir,`${unit}.d`));
    await mkdir(join(dir,'multi-user.target.wants'));
    const rows=[];
    for (const phase of ['trial','restart-armed','enabled']) {
      const bytes = renderLinuxDaemonDropin({configuration:FIRST_INSTALL_CONFIGURATION,releaseFingerprint:FIRST_INSTALL_MANIFEST,
        entrypointPath:`/opt/gjc-remote/releases/${FIRST_INSTALL_ARCHIVE}/daemon/src/daemon.js`,restart:phase==='trial'?'no':'on-failure'});
      if (phase !== 'trial') await unlink(dropin);
      await writeFile(dropin,bytes,{flag:'wx'});
      if (phase === 'enabled') await symlink(`../${templateName}`,join(dir,'multi-user.target.wants',unit));
      const initialUnit = phase === 'enabled' ? 'multi-user.target' : unit;
      const dump = run(['--system','--test',`--unit=${initialUnit}`]);
      const lines = loadedUnit(dump,unit,join(dir,templateName));
      const dropins = lines.filter(line => line.startsWith('DropIn Path: '));
      if (dropins.length !== 1 || dropins[0] !== `DropIn Path: ${dropin}`) throw new Error('unexpected target drop-ins');
      if (privateNetwork) loadedUnit(dump,registry,join(dir,registry));
      const edges = verifiedEdges(lines,phase);
      rows.push({phase,initialUnit,dropinSha256:sha(await readFile(dropin)),edges});
    }
    return { scope:'offline-systemd-transaction-only', serviceStarted:false, writesToServiceManager:0, uid:process.getuid(),
      manager,networkProfile:FIRST_INSTALL_NETWORK,unit,originalSha256:sha(original),templateSha256:sha(template),rows };
  } finally { await rm(dir,{recursive:true,force:true}); }
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv.length !== 2) throw new Error('offline inspector takes no arguments');
  process.stdout.write(`${JSON.stringify(await inspectLinuxFirstInstallUnit())}\n`);
}
