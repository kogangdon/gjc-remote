import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { copyFile, cp, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import test from 'node:test';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { capabilities, capabilitySignatures, contractRevision } from '../src/capabilities.js';
import {
  CONTROLLER_NATIVE_PURPOSE, assertControllerNativeExports, controllerNativeContract, controllerNativeSignaturePreimage,
} from '../src/service-controller-native-provenance.js';
import { FIRST_INSTALL_MANIFEST } from '../src/service-linux-install-candidate.js';
import { FIRST_INSTALL_NETWORK } from '../src/service-linux-first-install-scope.js';
import {
  LINUX_FIRST_INSTALL_ADAPTER_PATHS as PATHS,
  selectReviewedLinuxFirstInstallationInternal,
  snapshotLinuxFirstInstallAdapterFixtureInternal,
  snapshotLinuxFirstInstallLaunchInternal,
} from '../src/service-linux-first-install-adapter.js';

// Source/data and controlled file-model tests only. No real native module,
// root process, systemd, helper, peer, protected
// store or installed service is executed. Modeled UIDs never establish admission.
const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const commit = (bytes) => ({ byteLength: bytes.length, sha256: hash(bytes) });
const roles = Object.fromEntries(Object.entries({ management: 1000, bot: 999, recovery: 995, daemon: 997, system: 0 })
  .map(([name, value]) => [name, { kind: 'uid', value: `uid:${value}` }]));
const bootId = 'linux:00112233-4455-6677-8899-aabbccddeeff';
function fixture() {
  return { schemaVersion: 1,
    binding: { schemaVersion: 1, guest: 'gjc-issue240-first-install', generation: 'a'.repeat(64), manifestFingerprint: FIRST_INSTALL_MANIFEST,
      environmentSha256: 'b'.repeat(64), runtimeSha256: 'c'.repeat(64), scopeFingerprint: 'd'.repeat(64), roles: structuredClone(roles),
      managementGid: 1000, peerUid: 999, peerUrl: 'ws://127.0.0.1:13791' },
    controller: { manifest: commit(Buffer.from('manifest')), policy: commit(Buffer.from('policy')),
      signature: commit(Buffer.from('signature')), package: commit(Buffer.from('package')), addon: commit(Buffer.from('addon')),
      sourceTreeSha256: 'e'.repeat(64), signingKeyFingerprint: 'f'.repeat(64) },
    installer: { node: commit(Buffer.from('inert node bytes')), entrypoint: commit(Buffer.from('inert entrypoint bytes')) },
    peer: { gid: 989, daemonGid: 988 },
  };
}
const otherNetwork = FIRST_INSTALL_NETWORK === 'systemd-private' ? 'guest-loopback' : 'systemd-private';
function launch() {
  return { networkProfile: FIRST_INSTALL_NETWORK, installer: { pid: 41001, startTime: '123456', bootId },
    peerProcess: { pid: 41002, startTime: '123450', bootId, executableSha256: hash(Buffer.from('inert node bytes')),
      netns: { device: '4', inode: '4026531999' } } };
}
const boundedRefusal = (error) => error?.code === 'SERVICE_UNSUPPORTED' && error.operation === 'install' &&
  error.writes === 0 && error.ambiguous === false && error.message === 'Linux first-install operation refused';
function assertFrozen(value) {
  if (value !== null && typeof value === 'object') {
    assert.equal(Object.isFrozen(value), true);
    for (const item of Object.values(value)) assertFrozen(item);
  }
}

test('offline fixture normalization snapshots immutable data without authorizing an installation', () => {
  const input = fixture();
  const snapshot = snapshotLinuxFirstInstallAdapterFixtureInternal(input);
  assert.deepEqual(snapshot, input);
  assert.notStrictEqual(snapshot.binding.roles, input.binding.roles);
  assertFrozen(snapshot);
  input.binding.roles.management.value = 'uid:1234';
  assert.equal(snapshot.binding.roles.management.value, 'uid:1000');
  assert.equal(PATHS.generation, '/opt/gjc-first-install/g003-first-install-v1');
  assert.equal(PATHS.peerSocket, '/run/gjc-first-install/peer/registry.sock');
  assert.equal(PATHS.peerKey, '/etc/gjc-first-install/g003-first-install-v1/installer-ipc.key');
  assert.equal(PATHS.launch, '/etc/gjc-first-install/g003-first-install-v1/install-attempt/launch.json');
  assert.equal(PATHS.candidate, `${PATHS.generation}/candidate.json`);
  const observed = launch();
  const correlated = snapshotLinuxFirstInstallLaunchInternal(observed, snapshot);
  assert.deepEqual(correlated, observed);
  assertFrozen(correlated);
  assert.notStrictEqual(correlated.installer, observed.installer);
  assert.equal(Object.hasOwn(snapshot.installer, 'pid'), false, 'future process identity is not part of the immutable candidate');
});

for (const [name, mutate] of [
  ['fake approval', (f) => { f.approved = true; }],
  ['request path', (f) => { f.controller.path = '/request-selected'; }],
  ['wrong guest', (f) => { f.binding.guest = 'another-guest'; }],
  ['wrong generation', (f) => { f.binding.generation = 'F'.repeat(64); }],
  ['trailing generation newline', (f) => { f.binding.generation += '\n'; }],
  ['application substitution', (f) => { f.binding.manifestFingerprint = '1'.repeat(64); }],
  ['overlapping roles', (f) => { f.binding.roles.management.value = f.binding.roles.daemon.value; }],
  ['privileged peer', (f) => { f.binding.peerUid = 0; }],
  ['foreign peer URL', (f) => { f.binding.peerUrl = 'ws://192.0.2.1:13791'; }],
  ['oversized addon', (f) => { f.controller.addon.byteLength = 16 * 1024 * 1024 + 1; }],
  ['unbounded policy', (f) => { f.controller.policy.byteLength = Number.MAX_SAFE_INTEGER; }],
  ['missing source commitment', (f) => { f.controller.sourceTreeSha256 = null; }],
  ['bad key commitment', (f) => { f.controller.signingKeyFingerprint = Symbol('not-data'); }],
  ['per-process offline identity', (f) => { f.installer.pid = 41001; }],
]) {
  test(`offline fixture refuses ${name} without creating authority`, () => {
    const value = fixture();
    mutate(value);
    assert.throws(() => snapshotLinuxFirstInstallAdapterFixtureInternal(value), boundedRefusal);
  });
}

for (const [name, mutate] of [
  ['wrong network', (l) => { l.networkProfile = otherNetwork; }],
  ['missing network', (l) => { delete l.networkProfile; }],
  ['different boot', (l) => { l.peerProcess.bootId = 'linux:11112233-4455-6677-8899-aabbccddeeff'; }],
  ['same process', (l) => { l.peerProcess.pid = l.installer.pid; }],
  ['different peer image', (l) => { l.peerProcess.executableSha256 = '0'.repeat(64); }],
  ['noncanonical start', (l) => { l.installer.startTime = '001'; }],
  ['trailing start newline', (l) => { l.installer.startTime = '1\n'; }],
  ['zero inode', (l) => { l.peerProcess.netns.inode = '0'; }],
  ['invented approval', (l) => { l.approved = true; }],
  ['obsolete publication handoff', (l) => { l.publicationHandoff = {}; }],
]) {
  test(`per-launch correlation refuses ${name} without changing the offline candidate`, () => {
    const f = fixture(), l = launch();
    mutate(l);
    assert.throws(() => snapshotLinuxFirstInstallLaunchInternal(l, f), boundedRefusal);
  });
}

test('fixture descriptors, proxies and authority callbacks are never executed', () => {
  let reads = 0;
  for (const field of ['binding', 'controller', 'installer', 'peer']) {
    const value = fixture();
    Object.defineProperty(value, field, { enumerable: true, get() { reads += 1; assert.fail('fixture getter'); } });
    assert.throws(() => snapshotLinuxFirstInstallAdapterFixtureInternal(value), boundedRefusal);
  }
  const proxy = new Proxy(fixture(), { getPrototypeOf() { reads += 1; assert.fail('fixture proxy'); } });
  assert.throws(() => snapshotLinuxFirstInstallAdapterFixtureInternal(proxy), boundedRefusal);
  const input = { fixture: fixture() };
  Object.defineProperty(input, 'launch', { enumerable: true, get() { reads += 1; assert.fail('handoff getter'); } });
  assert.equal(selectReviewedLinuxFirstInstallationInternal(input), null);
  assert.equal(reads, 0);
});

test('stock adapter remains denied and the private selector rejects unrelated invocations', async () => {
  const stock = await import('../src/service-linux-first-installation.js');
  assert.equal(stock.linuxFirstInstallation, null);
  assert.equal(selectReviewedLinuxFirstInstallationInternal(), null);
});

const stockContract = { contractVersion: 5, contractRevision, napi: 8, capabilities, capabilitySignatures };
test('controller requires stable own synchronous exports and an exact data-only contract', () => {
  let calls = 0;
  const unexpected = () => { calls += 1; };
  const consume = 'consume_install_v3';
  const oldBatch = 'write_service_artifact_batch_v2';
  for (const mutate of [
    ...['begin', 'consume', 'seal', 'publish', 'close'].map((key) => (addon) => { delete addon[`${key}_install_v3`]; }),
    (addon) => { addon[oldBatch] = unexpected; },
    (addon) => { delete addon[consume]; addon[oldBatch] = unexpected; },
    (addon) => { delete addon[consume]; addon.other = unexpected; },
    (addon) => { addon[Symbol('extra')] = unexpected; },
    (addon) => { addon[consume] = async () => {}; },
    (addon) => { addon[consume] = function* () {}; },
    (addon) => { addon[consume] = new Proxy(unexpected, {}); },
    (addon) => { Object.defineProperty(addon, consume, { get: unexpected }); },
    (addon, report) => { addon.native_control_contract = () => { addon[consume] = () => {}; return report; }; },
    (addon, report) => { addon.native_control_contract = () => { Object.setPrototypeOf(addon, null); return report; }; },
    (addon, report) => { addon.native_control_contract = () => {
      Object.defineProperty(addon, consume, { get: unexpected });
      return report;
    }; },
    (addon) => { addon.native_control_contract = () => stockContract; },
    (_, report) => { report.contractRevision += 1; },
    (_, report) => { report.controllerBatchVersion = 2; },
    (_, report) => { report.capabilities.reverse(); },
    (_, report) => { report.capabilities[report.capabilities.length - 1] = oldBatch; },
    (_, report) => {
      report.capabilitySignatures[oldBatch] = report.capabilitySignatures[consume];
      delete report.capabilitySignatures[consume];
    },
    (_, report) => { report.controllerSessionVersion += 1; },
    (_, report) => { delete report.controllerSessionVersion; },
    (_, report) => { delete report.controllerDurability; },
    (_, report) => { report.controllerDurability = 'file-sync'; },
    (_, report) => { report.controllerDurability = 'syncfs-v1'; },
    (_, report) => { Object.defineProperty(report, 'extra', { value: true }); },
    (_, report) => { Object.defineProperty(report, 'controllerSessionVersion', { get: unexpected }); },
    (_, report) => { delete report.capabilitySignatures[consume][1]; },
    (_, report) => { report.capabilitySignatures[consume].push('extra'); },
    (_, report) => { report.capabilitySignatures.publish_service_directory_no_replace[3] = 'expectedSourceAndDeadline'; },
  ]) {
    const report = structuredClone(controllerNativeContract);
    const addon = Object.fromEntries(report.capabilities.map((name) => [name, unexpected]));
    addon.native_control_contract = () => report;
    assertControllerNativeExports(addon);
    mutate(addon, report);
    assert.throws(() => assertControllerNativeExports(addon), { code: 'FIRST_INSTALL_CONTROLLER_PROVENANCE_INVALID' });
  }
  assert.equal(calls, 0, 'neither accessors nor native operations may run during validation');
});

async function signedModel(fault) {
  const f = fixture();
  const packageBytes = await readFile(new URL('../package.json', import.meta.url));
  const addonBytes = Buffer.from('INERT CONTROLLER FILE MODEL: never executable');
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const der = publicKey.export({ format: 'der', type: 'spki' });
  const policyBytes = canonicalJsonBytes({ schemaVersion: 1, purpose: 'gjc.first-install.controller-native-policy/v1',
    authorizedPurpose: CONTROLLER_NATIVE_PURPOSE, platform: 'linux', architecture: 'x64', sourceTreeSha256: f.controller.sourceTreeSha256,
    keys: [{ keyId: 'inert-controller-model', algorithm: 'ed25519', publicKeySpki: der.toString('base64') }] });
  const contract = fault === 'stock-manifest' ? stockContract : controllerNativeContract;
  const manifestBytes = canonicalJsonBytes({ ...contract, package: '@gjc-remote/native-control', version: '2.1.0',
    platform: 'linux', arch: 'x64', addon: 'native_control.node', sha256: hash(addonBytes) });
  const signature = { schemaVersion: 1, purpose: CONTROLLER_NATIVE_PURPOSE, platform: 'linux', architecture: 'x64',
    keyId: 'inert-controller-model', algorithm: 'ed25519', signature: '' };
  signature.signature = sign(null, controllerNativeSignaturePreimage(manifestBytes, policyBytes, signature), privateKey).toString('base64');
  const files = { node: Buffer.from('inert node bytes'), entrypoint: Buffer.from('inert entrypoint bytes'),
    package: packageBytes, addon: addonBytes, manifest: manifestBytes, policy: policyBytes, signature: canonicalJsonBytes(signature) };
  for (const name of ['package', 'addon', 'manifest', 'policy', 'signature']) f.controller[name] = commit(files[name]);
  f.controller.signingKeyFingerprint = hash(der);
  return { fixture: f, launch: launch(), files };
}

async function modeledPackage(t, fault) {
  const root = await mkdtemp(join(tmpdir(), 'gjc-first-adapter-model-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await cp(new URL('../src/', import.meta.url), join(root, 'src'), { recursive: true });
  await copyFile(new URL('../test-fixtures/service-linux-first-installation.template.mjs', import.meta.url),
    join(root, 'src/service-linux-first-installation.js'));
  await copyFile(new URL('../package.json', import.meta.url), join(root, 'package.json'));
  await symlink(fileURLToPath(new URL('../../node_modules', import.meta.url)), join(root, 'node_modules'), process.platform === 'win32' ? 'junction' : 'dir');
  const model = await signedModel(fault);
  if (fault === 'alternate-build' || fault === 'peer-alternate-topology') {
    await writeFile(join(root, 'src/service-linux-first-install-network.js'),
      `export const FIRST_INSTALL_NETWORK = '${otherNetwork}';\n`);
    model.launch.networkProfile = otherNetwork;
  }
  if (fault === 'changed-bytes') model.files.addon = Buffer.from('changed inert bytes');
  if (fault === 'bad-signature') {
    const signature = JSON.parse(model.files.signature);
    signature.signature = Buffer.alloc(64, 1).toString('base64');
    model.files.signature = canonicalJsonBytes(signature);
    model.fixture.controller.signature = commit(model.files.signature);
  }
  if (fault === 'wrong-source') model.fixture.controller.sourceTreeSha256 = '1'.repeat(64);
  if (fault === 'wrong-controller-purpose') {
    const policy = JSON.parse(model.files.policy);
    policy.authorizedPurpose = 'gjc.production.native/v1';
    model.files.policy = canonicalJsonBytes(policy);
    model.fixture.controller.policy = commit(model.files.policy);
  }
  const { binding, controller, installer } = model.fixture;
  const tree = ['node', 'entrypoint', 'package', 'addon', 'manifest', 'policy', 'signature'].map((name) => ({
    path: PATHS[name].slice(PATHS.controller.length + 1), kind: 'file', target: null,
    mode: ['node', 'entrypoint', 'addon'].includes(name) ? 0o555 : 0o444, ...(installer[name] ?? controller[name]),
  }));
  tree.push({ path: 'runtime/bin/bun', kind: 'file', target: null, mode: 0o555, byteLength: 501, sha256: binding.runtimeSha256 });
  if (fault === 'duplicate-runtime') tree.push(tree.at(-1));
  if (fault === 'missing-runtime') tree.pop();
  model.files.candidate = canonicalJsonBytes({ schemaVersion: 1, kind: 'gjc-first-install-unapproved-candidate', approved: false,
    evidenceProfile: fault === 'old-receipt' ? 'linux-package-v2' : 'linux-package-v3',
    fixed: { guest: binding.guest, generationPath: PATHS.generation, platform: 'linux', architecture: 'x64' },
    release: { applicationFingerprint: FIRST_INSTALL_MANIFEST }, reviewedTreeSha256: controller.sourceTreeSha256, tree: { controller: tree } });
  binding.generation = hash(model.files.candidate);
  const record = { schemaVersion: 1, profile: 'direct-reviewed-copy-v1', networkProfile: model.launch.networkProfile,
    copySha256: '8'.repeat(64),
    candidateSha256: binding.generation, scopeFingerprint: binding.scopeFingerprint, environmentSha256: binding.environmentSha256,
    installer: model.launch.installer, peerProcess: { ...model.launch.peerProcess } };
  if (fault !== 'injected-peer-hash') delete record.peerProcess.executableSha256;
  if (fault === 'wrong-profile') record.profile = 'other';
  if (fault === 'wrong-network') record.networkProfile = otherNetwork;
  if (fault === 'missing-network') delete record.networkProfile;
  if (fault === 'bad-copy') record.copySha256 = 'invalid';
  if (fault === 'changed-candidate') record.candidateSha256 = '0'.repeat(64);
  if (fault === 'changed-policy') model.files.policy = Buffer.from('changed');
  if (fault === 'changed-node') model.files.node = Buffer.from('changed');
  model.files.launch = Buffer.from(JSON.stringify(record) + (fault === 'missing-lf' ? '' : '\n'));
  await writeFile(join(root, 'src/adapter-model-data.mjs'), `export const fixture=${JSON.stringify(model.fixture)};\n` +
    `export const launch=${JSON.stringify(model.launch)};\n` +
    `export const contents=${JSON.stringify(Object.fromEntries(Object.entries(model.files).map(([name, bytes]) => [name, bytes.toString('base64')])))};\n` +
    `export const fault=${JSON.stringify(fault)};\n`);
  await writeFile(join(root, 'src/adapter-file-model.mjs'), `
    import assert from 'node:assert/strict';
    import { constants } from 'node:fs';
    import { createHash } from 'node:crypto';
    import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
    import { fixture, launch, contents, fault } from './adapter-model-data.mjs';
    import { controllerNativeContract } from './service-controller-native-provenance.js';
    const contract=fault==='stock-addon'?${JSON.stringify(stockContract)}:controllerNativeContract;
    const { capabilities }=contract;
    export { constants };
    export const trace={opened:[],closed:[],loaded:[],operationalCalls:0,contractCalls:0,observations:0,reads:0};
    const root=${JSON.stringify(PATHS.controller)};
    const paths=${JSON.stringify(PATHS)};
    const files=new Map(Object.entries(contents).map(([name, encoded],index)=>[paths[name],{
      name,bytes:Buffer.from(encoded,'base64'),ino:BigInt(index+20),mode:BigInt(0o100000 |
        (['node','entrypoint','addon'].includes(name)?0o555:name==='launch' && fault!=='launch-mode'?0o400:0o444))}]));
    const handles=new Map(); let next=40;
    const facts=(file)=>({dev:1n,ino:file.ino,mode:file.mode,uid:fault===file.name+'-owner'?1000n:0n,gid:0n,nlink:1n,size:BigInt(file.bytes.length),mtimeNs:1n,ctimeNs:1n,
      isFile:()=>true,isDirectory:()=>false,isSocket:()=>false});
    export function lstatSync(path){
      trace.reads++;
      if(path.endsWith('/install-attempt'))return {uid:0n,gid:0n,mode:fault==='attempt-mode'?0o40755n:0o40700n,isDirectory:()=>true};
      const file=files.get(path);
      if(file){const value=facts(file);if(fault==='swapped-addon' && file.name==='addon')value.ino+=1n;return value;}
      if(path.includes('installer-ipc.key') || path.endsWith('registry.sock'))assert.fail('peer work must be deferred');
      return {uid:fault==='foreign-ancestor' && path===root?1000n:0n,gid:0n,mode:fault==='writable-ancestor' && path===root?0o40777n:0o40755n,isDirectory:()=>true};
    }
    export function openSync(path,flags){
      const file=files.get(path); assert.ok(file,'only fixed modeled files may open');
      assert.ok((flags&constants.O_NOFOLLOW)!==0);assert.ok((flags&constants.O_NONBLOCK)!==0);
      const fd=next++;handles.set(fd,file);trace.opened.push({fd,path});return fd;
    }
    export function closeSync(fd){assert.ok(handles.has(fd));const file=handles.get(fd);handles.delete(fd);trace.closed.push(fd);
      if(fault==='close-'+file.name)throw new Error('private close path /never/publish');}
    export function fstatSync(fd){assert.ok(handles.has(fd));return facts(handles.get(fd));}
    export function readSync(fd,target,offset,length,at){const file=handles.get(fd);assert.ok(file);return file.bytes.copy(target,offset,at,at+length);}
    export function readFileSync(path){
      trace.reads++;
      if(path==='/proc/self/stat'){const fields=Array(20).fill('0');fields[0]='R';fields[19]=fault==='wrong-start'?'99':launch.installer.startTime;
        return launch.installer.pid+' (inert model) '+fields.join(' ');}
      if(path==='/proc/self/status')return fault==='saved-uid'?'Uid: 0 0 1000 0\\nGid: 0 0 0 0\\n':'Uid: 0 0 0 0\\nGid: 0 0 0 0\\n';
      assert.equal(path,'/proc/sys/kernel/random/boot_id');return fault==='wrong-boot'?'11112233-4455-6677-8899-aabbccddeeff':launch.installer.bootId.slice(6);
    }
    export function realpathSync(path){trace.reads++;if(path===paths.node)return fault==='wrong-interpreter'?'/other/node':path;assert.equal(path,paths.bin);return paths.entrypoint;}
    export function statSync(path){
      assert.ok(path==='/proc/1/ns/net'||path==='/proc/self/ns/net');
      if(path==='/proc/self/ns/net' && fault==='peer-installer-netns')return {dev:5n,ino:4026531999n};
      const shared=launch.networkProfile==='guest-loopback';
      const mismatch=fault==='peer-topology'||fault==='peer-alternate-topology';
      return {dev:4n,ino:shared!==mismatch?4026531999n:4026532000n};
    }
    export function spawnSync(command,args,options){
      trace.observations++;
      assert.equal(command,'/usr/bin/setpriv');
      assert.deepEqual(args.slice(0,3),['--reuid=999','--regid=989','--clear-groups']);
      assert.equal(args.at(-2),paths.node);
      const peer=launch.peerProcess;
      assert.equal(JSON.parse(options.input).pid,peer.pid);
      return {status:0,signal:null,stderr:Buffer.alloc(0),stdout:canonicalJsonBytes({
        pid:peer.pid,uid:fault==='peer-uid'?998:999,gid:fault==='peer-gid'?999:989,collectorUid:999,groups:[],
        startTime:fault==='peer-start'?'2':peer.startTime,bootId:peer.bootId,
        image:{sha256:fault==='peer-image'?'a'.repeat(64):peer.executableSha256},
        netns:fault==='peer-netns'?{device:'4',inode:'1'}:peer.netns})};
    }
    const env={PATH:root+'/runtime/bin:'+root+'/node_modules/.bin',HOME:'/nonexistent',LANG:'C',LC_ALL:'C',TZ:'UTC'};
    if(fault==='foreign-environment')env.NODE_OPTIONS='--require=/never/publish';
    export const modelProcess={platform:'linux',arch:'x64',getuid:()=>fault==='nonroot'?1000:0,geteuid:()=>0,getgid:()=>0,getegid:()=>0,getgroups:()=>[0],
      pid:fault==='wrong-process'?launch.installer.pid+1:launch.installer.pid,cwd:()=> '/',execArgv:[],
      argv:[paths.node,fault==='wrong-main'?paths.entrypoint:paths.bin,fault==='wrong-argv'?'status':'install',
        ...(fault==='extra-argv'?['--extra']:[])],execPath:paths.node,env,
      dlopen(module,path){
        assert.match(path,/^\\/proc\\/self\\/fd\\/[0-9]+$/);const fd=Number(path.slice(path.lastIndexOf('/')+1));
        assert.ok(handles.has(fd),'verified descriptor stays open through dlopen');const file=handles.get(fd);assert.equal(file.name,'addon');
        trace.loaded.push({fd,path,sha256:createHash('sha256').update(file.bytes).digest('hex')});
        const addon={};for(const name of capabilities)Object.defineProperty(addon,name,{value(){trace.operationalCalls+=1;assert.fail('no native operation in assembly');},configurable:true});
        Object.defineProperty(addon,'native_control_contract',{value(){trace.contractCalls+=1;
          return fault==='bad-contract'?{...contract,contractVersion:0}:contract;}});
        trace.addon=addon;
        trace.session=Object.fromEntries(['begin','consume','seal','publish','close'].map(key=>[key,addon[key+'_install_v3']]));
        if(fault==='missing-export')delete addon[capabilities[0]];
        if(fault==='extra-export')addon.uncommitted=()=>{};
        if(fault==='loader-mutated')file.ino+=1n;
        module.exports=addon;
      }};
  `);
  const path = join(root, 'src/service-linux-first-install-adapter.js');
  const source = await readFile(path, 'utf8');
  assert.equal(source.split("from 'node:fs';").length, 2);
  await writeFile(path, "import {modelProcess as process} from './adapter-file-model.mjs';\n" +
    source.replace("from 'node:fs';", "from './adapter-file-model.mjs';"));
  const observation = join(root, 'src/service-linux-install-observation.js');
  await writeFile(observation, "import {modelProcess as process} from './adapter-file-model.mjs';\n" +
    (await readFile(observation, 'utf8')).replace("from 'node:fs';", "from './adapter-file-model.mjs';")
      .replace("from 'node:child_process';", "from './adapter-file-model.mjs';"));
  return root;
}

const controlled = { skip: process.platform !== 'linux' || process.arch !== 'x64' || process.getuid?.() === 0 };
const inert = ['nonroot', 'wrong-argv', 'extra-argv', 'wrong-main', 'foreign-environment'];
const refused = [...inert, 'wrong-process', 'wrong-start', 'wrong-boot', 'saved-uid', 'wrong-interpreter',
  'launch-owner', 'launch-mode', 'candidate-owner', 'attempt-mode', 'wrong-profile', 'wrong-network', 'missing-network',
  'injected-peer-hash', 'bad-copy', 'old-receipt',
  'missing-lf', 'changed-candidate', 'duplicate-runtime', 'missing-runtime', 'changed-policy', 'wrong-source',
  'foreign-ancestor', 'writable-ancestor'];
for (const fault of [...refused, 'none', 'close-launch', 'close-candidate', 'close-policy', 'changed-node', 'changed-bytes', 'bad-signature', 'wrong-controller-purpose',
  'alternate-build', 'peer-start', 'peer-uid', 'peer-gid', 'peer-image', 'peer-netns', 'peer-installer-netns',
  'peer-topology', 'peer-alternate-topology',
  'swapped-addon', 'stock-manifest', 'stock-addon', 'missing-export', 'extra-export', 'bad-contract', 'loader-mutated', 'close-addon']) {
  test(`controlled installed slot and same controller fd, fault: ${fault}`, controlled, async (t) => {
    const root = await modeledPackage(t, fault);
    const child = spawnSync(process.execPath, ['--input-type=module', '--eval', `
      import assert from 'node:assert/strict';
      import {fixture,fault} from ${JSON.stringify(pathToFileURL(join(root, 'src/adapter-model-data.mjs')).href)};
      import {trace} from ${JSON.stringify(pathToFileURL(join(root, 'src/adapter-file-model.mjs')).href)};
      import {selectReviewedLinuxFirstInstallationInternal} from ${JSON.stringify(pathToFileURL(join(root, 'src/service-linux-first-install-adapter.js')).href)};
      import {linuxFirstInstallation as select} from ${JSON.stringify(pathToFileURL(join(root, 'src/service-linux-first-installation.js')).href)};
      assert.equal(trace.reads,0,'module import never opens the launch record');
      if(['close-launch','close-candidate','close-policy'].includes(fault)){
        assert.throws(select,error=>error.code==='SERVICE_IO_FAILED' && error.writes===0 && error.ambiguous===true &&
          !error.message.includes('/never/publish'));
        assert.equal(select(),null);
        assert.equal(trace.loaded.length,0);
        assert.equal(trace.observations,0);
        assert.deepEqual(trace.closed,trace.opened.map(entry=>entry.fd));
        process.exit(0);
      }
      const adapter=select();
      assert.equal(selectReviewedLinuxFirstInstallationInternal(),null,'cannot recreate a selected adapter');
      assert.equal(trace.loaded.length,0);
      assert.equal(trace.observations,0);
      if(${inert.includes(fault)}){
        assert.equal(trace.opened.length,0);
        assert.equal(trace.reads,0);
      }
      if(${refused.includes(fault)}){
        assert.equal(adapter,null);
      }else{
        assert.equal(Object.isFrozen(adapter),true);
        assert.deepEqual(adapter.binding,fixture.binding);
        assert.equal(adapter.acquire({approved:true}),null,'a caller argument cannot convey authority');
        assert.deepEqual(trace.opened.map(entry=>entry.path),${JSON.stringify([PATHS.launch, PATHS.candidate, PATHS.policy])});
        assert.equal(trace.observations,0);
      }
      if(fault==='none'||fault==='alternate-build'){
        const authority=adapter.acquire();
        assert.equal(trace.observations,1);
        assert.deepEqual(authority.binding,fixture.binding);
        assert.deepEqual(Object.keys(authority).sort(),['binding','compatibility','installSession','native','prepareHostState','witness']);
        assert.equal(Object.isFrozen(authority),true);
        assert.equal(Object.isFrozen(authority.native),true);
        assert.equal('write_service_artifact_batch_v1' in authority.native,false);
        assert.equal('write_service_artifact_batch_v2' in authority.native,false);
        assert.equal('writeBatch' in authority.native,false);
        assert.equal('installSession' in authority.native,false);
        assert.equal(Object.isFrozen(authority.installSession),true);
        assert.equal(Object.getPrototypeOf(authority.installSession),Object.prototype);
        assert.deepEqual(Reflect.ownKeys(authority.installSession),['begin','consume','seal','publish','close']);
        for(const [key,fn] of Object.entries(trace.session)){
          const name=key+'_install_v3';
          assert.equal(typeof fn,'function');
          assert.equal(name in authority.native,false);
          assert.equal(Object.values(authority.native).includes(fn),false);
          delete trace.addon[name];
          assert.equal(authority.installSession[key],fn,'the verified raw method is separately captured');
          assert.throws(()=>{authority.installSession[key]=()=>{};},TypeError);
        }
        assert.equal(typeof authority.compatibility.verifyCandidate,'function');
        assert.equal(typeof authority.prepareHostState.prepare,'function');
        assert.equal(trace.loaded.length,1);
        assert.equal(trace.loaded[0].sha256,fixture.controller.addon.sha256);
        assert.equal(trace.contractCalls,1);
        await assert.rejects(authority.witness.arm({}),error=>error.code==='SERVICE_PENDING');
        await authority.witness.close();
      }else if(fault.startsWith('peer-')){
        assert.equal(adapter.acquire(),null);
        assert.equal(trace.observations,1);
        assert.equal(trace.loaded.length,0);
      }else if(adapter){
        assert.throws(()=>adapter.acquire(),error=>error.operation==='install' && error.writes===0 &&
          (fault==='close-addon'?error.code==='SERVICE_IO_FAILED' && error.ambiguous:error.code==='SERVICE_UNSUPPORTED') &&
          !error.message.includes('/never/publish'));
      }
      if(adapter)assert.equal(adapter.acquire(),null,'local reuse does not create a second authority');
      assert.equal(trace.operationalCalls,0);
      assert.deepEqual([...trace.closed].sort((a,b)=>a-b),trace.opened.map(entry=>entry.fd).sort((a,b)=>a-b));
      assert.equal(new Set(trace.closed).size,trace.closed.length,'each descriptor is closed exactly once');
      const noLoad=['changed-node','changed-bytes','bad-signature','wrong-controller-purpose','swapped-addon','stock-manifest'];
      if(noLoad.includes(fault))assert.equal(trace.loaded.length,0,'no unverified file is executable');
      if(fault==='stock-addon')assert.equal(trace.loaded.length,1,'stock exports refused after same-fd load');
      assert.equal(trace.opened.some(entry=>entry.path.endsWith('installer-ipc.key')),false);
    `], { cwd: root, encoding: 'utf8', timeout: 10000, maxBuffer: 65536 });
    assert.ifError(child.error);
    assert.equal(child.stderr, '', child.stderr);
    assert.equal(child.status, 0, child.stdout);
  });
}
