import assert from 'node:assert/strict';
import test from 'node:test';
import { tmpdir } from 'node:os';
import { mkdtemp, mkdir, rm } from 'node:fs/promises';
import { resolve } from 'node:path';
import { validateRequest, checkObservation, rejectAncestorModules } from '../verify-portable-windows.mjs';

const p = name => resolve(tmpdir(), 'portable-fixtures', name);
const hash = '1'.repeat(64);
const admission = { role: 'bot', root: p('pkg'), archive: p('bot.zip'), receipt: p('receipt.json'), receiptSha256: hash, source: 'a'.repeat(40), lockSha256: hash, bunSha256: hash };
const roles = { managementSid: 'S-1-5-21-1-2-3-1001', botSid: 'S-1-5-21-1-2-3-1002', recoverySid: 'S-1-5-21-1-2-3-1003', systemSid: 'S-1-5-18' };
const bot = { schemaVersion: 1, stage: 'bot', admission, actorSid: roles.botSid, nodeSha256: hash, state: p('scratch'), configPath: p('config/channels.json'), expectedFile: p('expected.json'), expectedSha256: hash, roles, finalizedExclusive: true };
test('bot requires role agreement and explicit finalized/exclusive fixture', () => {
  assert.equal(validateRequest(bot).stage,'bot');
  for(const change of [{finalizedExclusive:false},{actorSid:roles.managementSid},{roles:{...roles,recoverySid:roles.botSid}},{executable:p('other.exe')}]) assert.throws(()=>validateRequest({...bot,...change}));
});
test('live request cannot use payload or authority as writable scratch', () => {
  for(const state of [admission.root,p('pkg/subdir'),p('config'),p('config/subdir')])assert.throws(()=>validateRequest({...bot,state}));
  assert.throws(()=>validateRequest({...bot,admission:{...admission,role:'daemon'}}));
});
test('negative role stage cannot accept bindings; admission stage accepts no execution input', () => {
  const {roles:_r,finalizedExclusive:_f,...negative}=bot;
  assert.equal(validateRequest({...negative,stage:'missing-roles'}).stage,'missing-roles');
  assert.throws(()=>validateRequest({...negative,stage:'missing-roles',roles}));
  assert.throws(()=>validateRequest({schemaVersion:1,stage:'admit',admission,state:p('state')}));
});
test('receipt does not turn a different mode, local refusal or missing evidence into a live pass', () => {
  const r={version:1,probe:'portable-mapping',mode:'bot',status:'PASS',actualServiceLifecycle:false,dispatchAuthorized:false,selfTest:{role:'bot',mst:false,bst:true,writes:0},nativeVerified:true,finalizedExclusivePrerequisite:true,mappedChannels:1,expectedRouteMatched:true,workDir:null,sourceKind:'managed-v1',routeDisposition:'no-route'};
  assert.equal(checkObservation('bot','new',0,r),'PASS');
  for(const patch of [{mode:'management'},{nativeVerified:false},{mappedChannels:2},{routeDisposition:'open'},{selfTest:{...r.selfTest,writes:1}}])assert.throws(()=>checkObservation('bot','new',0,{...r,...patch}));
  assert.throws(()=>checkObservation('bot','new',1,r));
  assert.throws(()=>checkObservation('daemon-success','new',0,{schemaVersion:1,evidenceClass:'portable-checkout-local-loopback-fixture',mode:'success',status:'PASS',passed:true,runId:'stale'}));
  assert.throws(()=>checkObservation('daemon-success','new',0,{schemaVersion:1,evidenceClass:'portable-checkout-local-loopback-fixture',mode:'success',status:'PASS',passed:true,runId:'new',facts:{}}));
});

test('a package nested beneath an external module tree cannot run a live probe', async (t) => {
  const dir = await mkdtemp(resolve(tmpdir(), 'portable-ancestry-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await mkdir(resolve(dir, 'node_modules'));
  await assert.rejects(rejectAncestorModules(resolve(dir, 'nested', 'payload')), { code: 'PORTABLE_EXTERNAL_MODULES' });
});
