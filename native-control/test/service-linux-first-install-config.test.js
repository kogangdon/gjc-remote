import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname } from 'node:path/posix';
import { runInNewContext } from 'node:vm';
import test from 'node:test';
import { bindLinuxFirstInstallRequest, verifyFirstInstallEnvironment, GENERATION_ROOT } from '../src/service-linux-first-install-config.js';
import { FIRST_INSTALL_MANIFEST } from '../src/service-linux-install-candidate.js';

const target = { component: 'daemon', hostId: 'gjc-first-install-daemon' };
const roles = Object.fromEntries(Object.entries({ management:1000, daemon:997, recovery:995, bot:999, system:0 })
  .map(([name,id]) => [name,{kind:'uid',value:`uid:${id}`} ]));
const manifest = `${GENERATION_ROOT}/release/gjc-remote-service-linux-x64.manifest.json`;
const request = {schemaVersion:1,target,roles,source:{kind:'offline',applicationManifestPath:manifest,applicationSignaturePath:`${GENERATION_ROOT}/gjc-remote-service-linux-x64.manifest.json.sig`,
  applicationArchivePath:`${GENERATION_ROOT}/release/gjc-remote-service-0.4.0-rc.15-linux-x64.tar.gz`},
  configuration:{runtimePath:GENERATION_ROOT+'/controller/runtime/bin/bun',workingDirectory:'/var/lib/gjc-first-install/work',
    homeDirectory:'/var/lib/gjc-first-install/home',logDirectory:'/var/log/gjc-first-install'},
  expected:{serviceGeneration:0,applicationSequenceFloor:0,resourceProof:null}};
const peerUrl = 'ws://127.0.0.1:13791';
const token = 'a'.repeat(64);
const env = `HOST_ID=${target.hostId}\nHOST_LABEL=trial\nHOST_TOKEN=${token}\nBOT_WS_URL=${peerUrl}\nGJC_SHUTDOWN_TIMEOUT_MS=15000\n`;
const hash = s => createHash('sha256').update(s).digest('hex');
const binding = { schemaVersion:1, guest:'gjc-issue240-first-install', generation:'b'.repeat(64),
  runtimeSha256:'a'.repeat(64), environmentSha256:hash(env), scopeFingerprint:'c'.repeat(64),manifestFingerprint:FIRST_INSTALL_MANIFEST,
  roles,managementGid:1000,peerUid:999,peerUrl };

test('restart rechecks the configured runtime and environment, including same-byte replacement', () => {
  const source = readFileSync(new URL('../src/service-linux-install-host.js', import.meta.url), 'utf8');
  const runtime = request.configuration.runtimePath;
  const files = new Map([['/model/env', Buffer.from(env)], [runtime, Buffer.from('runtime')]]);
  const identities = new Map([...files].map(([name, bytes], i) => [name, {
    dev: 1n, ino: BigInt(i + 1), size: BigInt(bytes.length), nlink: 1n, uid: 0n, gid: 0n,
    mode: name === runtime ? 0o100555n : 0o100600n, isFile: () => true,
  }]));
  let closes = 0;
  // Run the production helpers with descriptor IO confined to this map.
  const verify = runInNewContext(`${source.slice(source.indexOf('function sameFile('),
    source.indexOf('export function createLinuxFirstInstallHost'))}\nverifyEnvironmentAndRuntime`, {
    Buffer, createHash, dirname, verifyFirstInstallEnvironment, constants: {},
    FIRST_INSTALL_ENV: '/model/env', installRefusal: (code) => Object.assign(new Error(), { code }),
    lstatSync: (path) => identities.get(path) ?? { uid: 0n, mode: 0o40755n, isDirectory: () => true },
    fstatSync: (path) => identities.get(path), openSync: (path) => path, closeSync: () => { closes++; },
    readSync: (path, buffer, offset, size, at) => files.get(path).copy(buffer, offset, at, at + size),
  });
  const bound = { ...binding, ...request, runtimeSha256: hash(files.get(runtime)) };
  const baseline = verify(bound);
  assert.equal(verify(bound, baseline).image.sha256, bound.runtimeSha256);
  for (const [name, identity] of identities) {
    identities.set(name, { ...identity, ino: 33n });
    assert.throws(() => verify(bound, baseline), { code: 'SERVICE_STALE' });
    identities.set(name, identity);
    files.get(name)[0] ^= 1;
    assert.throws(() => verify(bound, baseline));
    files.get(name)[0] ^= 1;
  }
  assert.equal(closes, 11);
});

function diagnosticFixture({ label = 'start.cgroup-state', alias, log, named, parent, write } = {}) {
  const source = readFileSync(new URL('../src/service-linux-install-host.js', import.meta.url), 'utf8');
  const sink = { dev: 1n, ino: 9007199254740993n, nlink: 1n, size: 0n, uid: 0n, gid: 0n,
    mode: 0o100600n, ctimeNs: 1n, mtimeNs: 1n, isFile: () => true, ...log };
  const writes = [];
  const report = runInNewContext(`${source.slice(source.indexOf('function sameFile('),
    source.indexOf('export function createLinuxFirstInstallHost'))}\nreportTrialFailure`, {
    fstatSync(fd, options) {
      if (options.bigint !== true) throw new Error();
      return fd === 2 || fd === alias ? sink : { dev: 1n, ino: sink.ino - 1n };
    },
    lstatSync(path, options) {
      if (options.bigint !== true) throw new Error();
      if (path === '/root/gjc-measure/install-errors.log') return { ...sink, ...named };
      if (path !== '/root' && path !== '/root/gjc-measure') throw new Error();
      return { isDirectory: () => true, uid: 0n, gid: 0n, mode: 0o40700n, ...parent };
    },
    writeSync(fd, line) { writes.push([fd, line]); return write ? write() : line.length; },
  });
  report({ firstInstallTrialDiagnostic: () => label });
  return writes;
}

test('trial diagnostics only permit fixed stage and predicate pairs on private stderr', () => {
  for (const label of ['start.policy-Environment', 'start.process-state', 'start.process-time', 'startup.cgroup-state',
    'final.tree-fingerprint', 'journal.order']) {
    assert.deepEqual(diagnosticFixture({ label }), [[2, `SERVICE_TRIAL_NOT_OBSERVED ${label}\n`]]);
  }
  for (const label of [null, 'start.policy-secret', 'journal.process-state', 'start.process-state\nsecret',
    { toString: () => 'start.process-state' }]) assert.deepEqual(diagnosticFixture({ label }), []);
});

test('trial diagnostics refuse aliasing, untrusted descriptors and path substitution', () => {
  for (const patch of [{ alias: 0 }, { alias: 1 }, { named: { ino: 9007199254740992n } },
    { named: { dev: 2n } }, { named: { ctimeNs: 2n } }, { parent: { uid: 997n } },
    { parent: { mode: 0o40770n } }, { parent: { isDirectory: () => false } },
    ...[{ uid: 1n }, { gid: 1n }, { mode: 0o100640n }, { mode: 0o104600n }, { size: 1n },
      { nlink: 2n }, { isFile: () => false }].map((log) => ({ log }))]) {
    assert.deepEqual(diagnosticFixture(patch), []);
  }
});

test('trial diagnostic short writes and IO errors never escape or retry', () => {
  for (const write of [() => 1, () => { throw new Error('write failure'); }]) {
    assert.deepEqual(diagnosticFixture({ write }), [[2, 'SERVICE_TRIAL_NOT_OBSERVED start.cgroup-state\n']]);
  }
});

test('accepts only the admitted exact request and returns no mutable principal references', () => {
  const bound = bindLinuxFirstInstallRequest(binding, request);
  assert.equal(bound.target.hostId, target.hostId); assert.equal(bound.configuration.runtimePath, request.configuration.runtimePath);
  assert.notStrictEqual(bound.roles.management, roles.management); assert.ok(Object.isFrozen(bound.roles.management));
  assert.equal(verifyFirstInstallEnvironment(Buffer.from(env), bound), hash(env));
});
for (const [name, change] of Object.entries({generation:x=>x.expected.serviceGeneration++,host:x=>x.target.hostId+='2',
  role:x=>x.roles.recovery.value='uid:998',source:x=>x.source.applicationSignaturePath+='2',
  runtime:x=>x.configuration.runtimePath='/usr/bin/bun',floor:x=>x.expected.applicationSequenceFloor=1})) {
  test(`rejects substitution of ${name} before any installation authority is used`, () => {
    const copy = structuredClone(request); change(copy); assert.throws(() => bindLinuxFirstInstallRequest(binding,copy));
  });
}
for (const value of ['ws://user@127.0.0.1:13791','wss://127.0.0.1:13791','ws://localhost:13791','ws://127.0.0.1:80','ws://127.0.0.1:13791/?extra']) {
  test(`rejects a noncanonical witness endpoint ${value}`, () => assert.throws(() => bindLinuxFirstInstallRequest({...binding,peerUrl:value},request)));
}
for (const [name, changed] of Object.entries({tokenFile:env+'HOST_TOKEN_FILE=/example\n',preload:env+'NODE_OPTIONS=--inspect\n',
  duplicate:env+'HOST_TOKEN='+token+'\n',lineContinuation:env.replace('trial','trial\\'),quoted:env.replace('trial','"trial"'),
  extraWhitespace:env.replace('HOST_ID=','HOST_ID ='),mismatchedId:env.replace(target.hostId,'other'),nonloopback:env.replace('127.0.0.1','192.0.2.1'),
  lateShutdown:env.replace('15000','35000'),weakToken:env.replace(token,'bad'),nonUtf8:env+'\xff'})) {
  test(`rejects ${name} even if those file bytes match the claimed digest`, () => {
    const bytes=Buffer.from(changed,'latin1'), bound={...binding,target,environmentSha256:hash(bytes)};
    assert.throws(() => verifyFirstInstallEnvironment(bytes,bound), error => error.code==='SERVICE_ACCESS_DENIED' && !error.message.includes(token));
  });
}
