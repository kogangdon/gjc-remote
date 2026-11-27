import { spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open, readdir, realpath } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseStrictJsonBytes } from '../shared/strict-json.js';
import { admitPortable } from './portable-admission.mjs';
import { validatePortableDaemonSmokeEvidence } from './portable-daemon-smoke.mjs';

const scripts = path.dirname(fileURLToPath(import.meta.url));
const verifier = path.dirname(scripts);
const digest = /^[a-f0-9]{64}$/;
const mappingStages = ['management', 'bot', 'missing-roles'];
const stages = ['admit', ...mappingStages, 'daemon-success', 'daemon-oversize'];
const fail = code => { throw Object.assign(new Error(code), { code }); };
function exact(record, fields) {
  return record !== null && typeof record === 'object' && !Array.isArray(record) &&
    Object.keys(record).length === fields.length && fields.every(k => Object.hasOwn(record, k));
}
function local(p) {
  if (typeof p !== 'string' || !path.isAbsolute(p) || path.resolve(p) !== p || p === path.parse(p).root ||
      /^[\\/]{2}/.test(p) || /[\x00-\x1f\x7f]/.test(p) || Buffer.byteLength(p)>4096 ||
      (process.platform==='win32' && (!/^[A-Za-z]:\\/.test(p) || /[:/]/.test(p.slice(2))))) fail('PORTABLE_PATH_INVALID');
  return p;
}
function contains(parent, child) { const r=path.relative(parent, child); return r==='' || (!r.startsWith('..'+path.sep) && r!=='..' && !path.isAbsolute(r)); }
function disjoint(a,b) { if(contains(a,b)||contains(b,a)) fail('PORTABLE_PATH_OVERLAP'); }
function same(a,b) {return process.platform==='win32'?a.toLowerCase()===b.toLowerCase():a===b;}
export async function rejectAncestorModules(root) {
  for (let dir = path.dirname(root); ; dir = path.dirname(dir)) {
    try {
      await lstat(path.join(dir, 'node_modules'));
      fail('PORTABLE_EXTERNAL_MODULES');
    } catch (e) {
      if (e.code !== 'ENOENT') throw e;
    }
    if (dir === path.dirname(dir)) return;
  }
}
async function physical(p,kind) {
  local(p); let q=p;
  for (;;) {const st=await lstat(q);if(st.isSymbolicLink()||!same(await realpath(q),q)||
    (q===p&&kind==='file'?(!st.isFile()||st.nlink!==1):!st.isDirectory())) fail('PORTABLE_PATH_INVALID');
    const up=path.dirname(q);if(up===q)break;q=up;}
}
async function smallJson(p,sha) {
  if(typeof sha!=='string'||!digest.test(sha)) fail('PORTABLE_PIN_INVALID');
  await physical(p,'file');const f=await open(p,constants.O_RDONLY);
  try{const st=await f.stat();if(st.size<=0||st.size>16384) fail('PORTABLE_INPUT_SIZE');
    const b=Buffer.alloc(st.size+1);let n=0;while(n<b.length){const v=await f.read(b,n,b.length-n,n);if(!v.bytesRead)break;n+=v.bytesRead;}if(n!==st.size||createHash('sha256').update(b.subarray(0,n)).digest('hex')!==sha)fail('PORTABLE_INPUT_DIGEST');
    return parseStrictJsonBytes(b.subarray(0,n),{maxBytes:16384,maxDepth:8,maxNodes:100});}finally{await f.close();}
}
function validRoles(r){const keys=['managementSid','botSid','recoverySid','systemSid'];return exact(r,keys)&&keys.every(k=>typeof r[k]==='string'&&/^S-1-(?:\d+-){1,14}\d+$/.test(r[k]))&&new Set(keys.map(k=>r[k])).size===4&&r.systemSid==='S-1-5-18';}
export function validateRequest(r){
  const stage=r?.stage;if(!stages.includes(stage))fail('PORTABLE_STAGE_INVALID');
  const fields=['schemaVersion','stage','admission'];if(stage!=='admit')fields.push('state','nodeSha256','actorSid');
  if(mappingStages.includes(stage)){fields.push('configPath','expectedFile','expectedSha256');if(stage!=='missing-roles')fields.push('roles');}
  if(stage==='bot')fields.push('finalizedExclusive');
  if(!exact(r,fields)||r.schemaVersion!==1||!exact(r.admission,['role','root','archive','receipt','receiptSha256','source','lockSha256','bunSha256']))fail('PORTABLE_REQUEST_INVALID');
  const a=r.admission;if(!['bot','daemon'].includes(a.role)||!['receiptSha256','lockSha256','bunSha256'].every(k=>typeof a[k]==='string'&&digest.test(a[k]))||typeof a.source!=='string'||!/^[0-9a-f]{40}$/.test(a.source))fail('PORTABLE_REQUEST_INVALID');
  for(const k of ['root','archive','receipt'])local(a[k]);
  if(stage==='admit')return r;
  if(stage==='bot'&&r.finalizedExclusive!==true)fail('PORTABLE_FINALITY_REQUIRED');
  if(a.role!==(mappingStages.includes(stage)?'bot':'daemon')||!digest.test(r.nodeSha256)||typeof r.actorSid!=='string'||!/^S-1-5-21-(?:\d+-){3}\d+$/.test(r.actorSid))fail('PORTABLE_REQUEST_INVALID');
  local(r.state);for(const p of [a.root,a.archive,a.receipt,verifier])disjoint(r.state,p);
  if(mappingStages.includes(stage)){local(r.configPath);local(r.expectedFile);if(!digest.test(r.expectedSha256)||path.basename(r.configPath)!=='channels.json')fail('PORTABLE_REQUEST_INVALID');
    for(const p of [r.state,a.root]){disjoint(p,path.dirname(r.configPath));disjoint(p,r.expectedFile)}
    if(stage!=='missing-roles'&&(!validRoles(r.roles)||r.actorSid!==r.roles[stage==='management'?'managementSid':'botSid']))fail('PORTABLE_ROLE_MISMATCH');}
  return r;
}
// Trusted checkout and OS, independently protected inputs and non-writable package ancestry
// are operator prerequisites. File hashing here does not attest DACLs or mapped images.
async function nodeHash(){const f=await open(process.execPath,'r');try{return await new Promise((res,rej)=>{const h=createHash('sha256'),s=f.createReadStream({autoClose:false});s.on('data',b=>h.update(b));s.on('error',rej);s.on('end',()=>res(h.digest('hex')));});}finally{await f.close();}}
function systemEnv(){return {SystemRoot:'C:\\Windows',WINDIR:'C:\\Windows',SystemDrive:'C:',ComSpec:'C:\\Windows\\System32\\cmd.exe',PATH:'C:\\Windows\\System32;C:\\Windows',PATHEXT:'.COM;.EXE;.BAT;.CMD'};}
function boundedChild(exe,args,env,cwd,ms){return new Promise((resolve,reject)=>{const c=spawn(exe,args,{env,cwd,shell:false,windowsHide:true,stdio:['ignore','pipe','pipe']});const chunks=[];let n=0,timed=false;const timer=setTimeout(()=>{timed=true;c.kill()},ms);const take=(b,save)=>{n+=b.length;if(n>65536)c.kill();else if(save)chunks.push(b)};c.stdout.on('data',b=>take(b,true));c.stderr.on('data',b=>take(b,false));c.once('error',()=>{clearTimeout(timer);reject(new Error('PORTABLE_CHILD_START'))});c.once('close',code=>{clearTimeout(timer);if(timed||n>65536)return reject(new Error('PORTABLE_CHILD_LIMIT'));resolve({code,text:Buffer.concat(chunks).toString('utf8').trim()})})});}
async function checkActor(r){const who='C:\\Windows\\System32\\whoami.exe';const env=systemEnv();const user=await boundedChild(who,['/user','/fo','csv','/nh'],env,r.state,5000),groups=await boundedChild(who,['/groups','/fo','csv','/nh'],env,r.state,5000);if(user.code!==0||groups.code!==0||!user.text.endsWith(',"'+r.actorSid+'"')||groups.text.includes('"S-1-5-32-544"'))fail('PORTABLE_ACTOR_INVALID');}
export async function verifyPortableRequest(requestPath,requestSha256){
  const r=validateRequest(await smallJson(requestPath,requestSha256));disjoint(r.admission.root,requestPath);if(r.stage!=='admit')disjoint(r.state,requestPath);
  const a=await admitPortable(r.admission);const runId=randomUUID();const base={schemaVersion:1,runId,requestSha256,stage:r.stage,admission:{role:a.role,files:a.files,archiveSha256:a.archiveSha256,receiptSha256:r.admission.receiptSha256,source:r.admission.source,lockSha256:r.admission.lockSha256},serviceLifecycle:false,liveDiscord:false,liveProvider:false};
  if(r.stage==='admit')return {...base,evidenceClass:'portable-checkout-byte-verification',status:'PASS'};
  if(process.platform!=='win32'||process.arch!=='x64'||process.versions.bun!==undefined||Number(process.versions.node.split('.')[0])<26||process.env.GJC_PORTABLE_CHECKOUT_TEST!=='1'||Object.keys(process.env).some(k=>k.toUpperCase()==='GJC_REMOTE_SERVICE_COMPONENT')||!same(process.env.SystemRoot??'','C:\\Windows'))fail('PORTABLE_LIVE_PRECONDITION');
  if(await nodeHash()!==r.nodeSha256)fail('PORTABLE_NODE_PIN_INVALID');await physical(r.state,'directory');if((await readdir(r.state)).length)fail('PORTABLE_STATE_NOT_EMPTY');await checkActor(r);
  await rejectAncestorModules(a.root);
  const env={...systemEnv(),BUN_RUNTIME_TRANSPILER_CACHE_PATH:'0',GJC_PORTABLE_CHECKOUT_TEST:'1',HOME:r.state,USERPROFILE:r.state,APPDATA:r.state,LOCALAPPDATA:r.state,TEMP:r.state,TMP:r.state};let exe,args;
  if(mappingStages.includes(r.stage)){
    await physical(r.configPath,'file');await smallJson(r.expectedFile,r.expectedSha256);if(r.roles)env.GJC_MANAGEMENT_ROLE_BINDINGS=JSON.stringify(r.roles);
    if(r.stage==='bot')env.GJC_PORTABLE_MAPPING_FINALIZED_EXCLUSIVE='1';
    exe=r.stage==='management'?process.execPath:a.runtime;args=[...(r.stage==='management'?[]:['--no-install','--no-env-file']),path.join(scripts,'portable-mapping-probe.mjs'),r.stage,a.root,r.configPath,r.expectedFile];
  }else{exe=a.runtime;args=['--no-install','--no-env-file',path.join(scripts,'portable-daemon-smoke.mjs'),a.root,r.state,r.stage==='daemon-success'?'success':'oversize',runId]}
  const child=await boundedChild(exe,args,env,r.state,mappingStages.includes(r.stage)?45000:180000);
  let observation;try{observation=parseStrictJsonBytes(Buffer.from(child.text),{maxBytes:65536,maxDepth:12,maxNodes:1000})}catch{fail('PORTABLE_CHILD_RECEIPT_INVALID')}
  const status=checkObservation(r.stage,runId,child.code,observation);
  return {...base,evidenceClass:'portable-checkout-local-test',status,observation};
}
export function checkObservation(stage,runId,exit,o){
  if(!o||!['PASS','FAIL','BLOCKED'].includes(o.status)||(exit===0)!==(o.status==='PASS'))fail('PORTABLE_CHILD_RECEIPT_INVALID');
  if(mappingStages.includes(stage)){
    if(o.version!==1||o.probe!=='portable-mapping'||o.mode!==stage||o.actualServiceLifecycle!==false||o.dispatchAuthorized!==false)fail('PORTABLE_CHILD_RECEIPT_INVALID');
    if(o.status==='PASS'){
      if(stage!=='missing-roles'&&(!o.selfTest||o.selfTest.role!==(stage==='bot'?'bot':'management')||o.selfTest.writes!==0||o.selfTest.bst!==(stage==='bot')||o.selfTest.mst!==(stage==='management')))fail('PORTABLE_CHILD_RECEIPT_INVALID');
      if(stage==='bot'&&(o.nativeVerified!==true||o.sourceKind!=='managed-v1'||o.finalizedExclusivePrerequisite!==true||o.mappedChannels!==1||o.expectedRouteMatched!==true||o.workDir!==null||o.routeDisposition!=='no-route'))fail('PORTABLE_CHILD_RECEIPT_INVALID');
      if(stage==='missing-roles'&&(o.nativeVerified!==false||o.readerCode!=='MANAGEMENT_ROLE_BINDING_REQUIRED'||o.mappedChannels!==0||o.routeDisposition!=='no-route'))fail('PORTABLE_CHILD_RECEIPT_INVALID');
    }
  }else if(!['daemon-success','daemon-oversize'].includes(stage)||o.schemaVersion!==1||o.evidenceClass!=='portable-checkout-local-loopback-fixture'||o.runId!==runId||o.mode!==(stage==='daemon-success'?'success':'oversize')||o.passed!==(o.status==='PASS'))fail('PORTABLE_CHILD_RECEIPT_INVALID');
  else if(o.passed){try{validatePortableDaemonSmokeEvidence(o.mode,o.facts)}catch{fail('PORTABLE_CHILD_RECEIPT_INVALID')}}
  return o.status;
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){try{const [flag,p,hashFlag,h,...tail]=process.argv.slice(2);if(flag!=='--request'||hashFlag!=='--request-sha256'||tail.length)fail('PORTABLE_USAGE');const res=await verifyPortableRequest(p,h);console.log(JSON.stringify(res));process.exitCode=res.status==='PASS'?0:1}catch(e){console.error(JSON.stringify({status:'BLOCKED',code:/^PORTABLE_[A-Z0-9_]+$/.test(e.code??'')?e.code:'PORTABLE_CHECK_REFUSED'}));process.exitCode=1}}
