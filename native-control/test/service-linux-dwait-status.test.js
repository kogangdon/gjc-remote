import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { runInNewContext } from 'node:vm';
import { ERROR_MESSAGES } from '../src/service-cli.js';
import { linuxFirstInstallConditionsArgv } from '../src/service-linux.js';
import { linuxStatusInstallation, matchesRunningProjection } from '../test-fixtures/service-linux-dwait-status.template.mjs';

const serviceKey = 'gjc-first-install-daemon-16ea138cc41a90c78d3a0fbea270c0df7b512cbdfcb441879ec7cca455022134';
const target = { serviceKey, component: 'daemon', platform: 'linux', architecture: 'x64' };
const binding = {
  generation: '5e2f7dcad31d6b250b175c25f6a258e1488886dfa648ce9dc83419587492559b', managementGid: 1000,
  roles: Object.fromEntries(Object.entries({ bot: 999, management: 1000, recovery: 995, daemon: 997, system: 0 })
    .map(([name, uid]) => [name, { kind: 'uid', value: `uid:${uid}` }])),
  canonicalPolicy: { sha256: '83975aea0f4268ac33d055987ec231d515772cb1438f2452f777795b2c892705' },
  privatePolicy: { sha256: '9961e3213f8fbdacbd26c9f415d22fbb316ad50eacac27a54eb6cbaa2c29cfc7' },
};
const boot = 'linux:901eac44-aa1d-49d4-920a-e9e3631ffd70';
const final = { manifestFingerprint: 'b49873bf222a081de5719a79db1faadf5450ac1edc8914efa613e055b0df645c',
  resourceProof: '981a833d17392013504848061b667a53e6a7c099859088edfe7cf398617ac0a4' };
const receipt = { ...target, ...final, serviceGeneration: 1, service: 'running', ownership: 'owned',
  activation: 'enabled', recovery: 'clean' };
const envelope = { status: 'ok', writes: 0, receipt };
const manager = { InvocationID: '9d655aa08cfd45f393e5ae3b7a0bbb33', MainPID: '27131', UID: '997', User: 'gjc-daemon',
  ActiveState: 'active', SubState: 'running', UnitFileState: 'enabled', LoadState: 'loaded',
  ConditionResult: 'yes', AssertResult: 'yes', Conditions: '[unprintable]', Asserts: '[unprintable]' };

const inactive = { ...manager, ActiveState: 'inactive', SubState: 'dead', MainPID: '0', UID: '[not set]', ControlGroup: '' };
const tx = { final, schemaVersion: 2, evidenceProfile: 'linux-package-v2', serviceKey,
  phase: 'committed', substep: 'observed', transactionFingerprint: 'fd660550c82fff3bf9b70bb572fcaaf21c6a2f8b74c5efadf5725ee792aecc5e' };

// Confine the actual B-side policy to a modeled, pinned executable. Neither
// W nor its input has a hook to provide the observer or its output.
const source = readFileSync(new URL('../test-fixtures/service-linux-dwait-status.template.mjs', import.meta.url), 'utf8');
const stoppedSource = source.replace('const stopped = false;', 'const stopped = true;')
  .replace('/opt/gjc-running-dwait-v1', '/opt/gjc-stopped-dwait-v1');
function model(fault = () => {}, cancelAt = 0, closeSync = () => {}, template = source) {
  const events = [];
  let checks = 0;
  const budget = {
    checkpoint() { return { admitted: ++checks !== cancelAt, remainingNs: 1234000000n }; },
    seal() { events.push('seal'); }, stop(reason) { events.push(reason); },
  };
  const policy = runInNewContext(`${template.slice(template.indexOf('const root ='), template.indexOf('export const linuxStatusInstallation'))}
    ${template.slice(template.indexOf('export function matchesRunningProjection')).replaceAll('export function', 'function')}
    ({ bracketRunningStatus, matchesRunningProjection, typed })`, {
    Buffer, linuxFirstInstallConditionsArgv, constants: {}, openSync: () => 3, closeSync,
    fstatSync: () => ({ isFile: () => true, uid: 0, gid: 0, size: 1, nlink: 1, mode: 0o755 }),
    readFileSync: () => Buffer.alloc(1), createHash: () => ({ update: () => ({ digest: () =>
      '55de316380235403dee2a22a24d1cd6106b461d967b857c9d25ffb80f41f2dc2' }) }),
    spawnSync(image, args, options) {
      assert.deepEqual([image, ...args], [...linuxFirstInstallConditionsArgv(`gjc-remote-daemon@${serviceKey}.service`)]);
      assert.equal(options.timeout, 1234);
      events.push('typed');
      const result = { status: 0, signal: null, stderr: Buffer.alloc(0), stdout: Buffer.from(policy.typed) };
      fault(result, events.length);
      return result;
    },
  });
  return { start: (t = target, b = binding) => policy.bracketRunningStatus(budget, t, b), events,
    matches: policy.matchesRunningProjection, typed: policy.typed };
}
test('dwait requires original committed V2 projection; checkout cannot acquire authority', () => {
  assert.equal(linuxStatusInstallation.acquire(), null);
  const stopped = model(undefined, 0, undefined, stoppedSource).matches;
  for (const [matches, current, other] of [[matchesRunningProjection, manager, inactive], [stopped, inactive, manager]]) {
    assert.equal(matches(tx, boot, current), true);
    assert.equal(matches(tx, boot, other), false);
    assert.equal(matches(tx, 'other', current), false);
    for (const field of Object.keys(current)) {
      assert.equal(matches(tx, boot, { ...current, [field]: current[field] ? '' : '/system.slice/unit' }), false, field);
    }
    for (const change of [{ phase: 'trial-start-intent' }, { schemaVersion: 1 }, { substep: 'action' },
      { final: { ...final, resourceProof: null } }, { transactionFingerprint: 'a'.repeat(64) }]) {
      assert.equal(matches({ ...tx, ...change }, boot, current), false);
    }
  }
  for (const change of [{ InvocationID: '', ConditionResult: 'no', AssertResult: 'no' },
    { InvocationID: 'a'.repeat(32) }, { UID: '997' }, { MainPID: '27131' }, { ConditionResult: 'no' }, { AssertResult: 'no' }]) {
    assert.equal(stopped(tx, boot, { ...inactive, ...change }), false);
  }
});
test('stopped-only B requires both prior-start typed proofs and an owned stopped receipt', () => {
  const stopped = fault => model(fault, 0, undefined, stoppedSource);
  const result = { ...envelope, receipt: { ...receipt, service: 'stopped' } };
  const good = stopped();
  assert.equal(good.typed.toString(), model().typed.toString().replace('"active"', '"inactive"').replace('"running"', '"dead"'));
  good.start().seal(result);
  assert.deepEqual(good.events, ['typed', 'typed', 'seal']);
  for (const change of [{ service: 'running' }, { ownership: 'absent' }, { activation: 'drifted' }]) {
    const bad = stopped();
    bad.start().seal({ ...result, receipt: { ...result.receipt, ...change } });
    assert.deepEqual(bad.events, ['typed', 'PROTOCOL']);
  }
  for (const [from, to] of [['148818217711', '0'], ['148818217712', '0'], ['true', 'false'],
    ['157,101', '157,102'], ['inactive', 'active'], ['dead', 'running']]) {
    const fault = r => { r.stdout = Buffer.from(r.stdout.toString().replace(from, to)); };
    assert.throws(() => stopped(fault).start());
    const late = stopped((r, n) => { if (n === 2) fault(r); });
    late.start().seal(result);
    assert.deepEqual(late.events, ['typed', 'typed', 'PROTOCOL']);
  }
});
test('observer descriptor retirement uncertainty is absorbing and never retried', () => {
  let closes = 0;
  const first = model(undefined, 0, () => { closes++; throw Error('unconfirmed'); });
  assert.throws(() => first.start(), { cleanupUncertain: true });
  assert.equal(closes, 1);
  assert.deepEqual(first.events, []);
  const last = model(undefined, 0, () => { if (++closes === 3) throw Error('unconfirmed'); });
  last.start().seal(envelope);
  assert.equal(closes, 3);
  assert.deepEqual(last.events, ['typed', 'PROTOCOL']);
});
test('B keeps first observer close failure ambiguous despite successful image retirement', async () => {
  const execution = readFileSync(new URL('../src/service-linux-status-execution.js', import.meta.url), 'utf8');
  let closes = 0, retired = 0, actors = 0;
  const observer = model(undefined, 0, () => { closes++; throw Error('unconfirmed'); });
  const execute = runInNewContext(`${execution.slice(execution.indexOf('function refusal('))
    .replace('export async function', 'async function')}\nexecuteBoundStatusInternal`, {
    Buffer, ERROR_MESSAGES, isMainThread: false, serviceStatusNativePolicyBinding: 'g004-controller',
    process: { platform: 'linux', arch: 'x64', getuid: () => 1000, geteuid: () => 1000,
      getgid: () => 1000, getegid: () => 1000, getgroups: () => [] },
    parseServiceRequest: () => ({ target, roles: binding.roles }), serviceKeyForTarget: t => t.serviceKey,
    serviceRolesFingerprint: JSON.stringify,
    loadCommittedControllerInventoryInternal: async () => ({ objects: [{ id: 'model', byteLength: 1, sha256: 'a'.repeat(64) }],
      actors: { command: 'model', host: 'model' }, bridge: 'model', nativeAddon: { addon: 'model' } }),
    prepareInstalledStatusImageSetInternal: async () => ({ close() { retired++; return { explicitlyClosed: true }; } }),
    statusSlot: { bracketRunningStatus: () => observer.start() },
    runStatusActorOperationInternal: () => { actors++; },
  });
  const result = await execute({ target, binding, generation: binding.generation, nonce: 'a'.repeat(32),
    budget: { checkpoint: () => ({ admitted: true }), stop() {}, decision: () => ({ state: 'open' }) } });
  assert.deepEqual([closes, retired, actors], [1, 1, 0]);
  assert.equal(result.cleanupConfirmed, false);
  assert.equal(result.retirementConfirmed, false);
  assert.equal(result.receipt.code, 'SERVICE_IO_FAILED');
  assert.equal(result.receipt.ambiguous, true);
  assert.equal(result.receipt.writes, 0);
});
test('only a matched pair of typed observations permits sealing the exact running receipt', () => {
  const good = model();
  good.start().seal(envelope);
  assert.deepEqual(good.events, ['typed', 'typed', 'seal']);
  const wrong = model();
  assert.throws(() => wrong.start({ ...target, serviceKey: 'other' }));
  assert.throws(() => wrong.start(target, { ...binding, managementGid: 999 }));
  assert.deepEqual(wrong.events, []);
  for (const change of [{ recovery: 'pending' }, { ownership: 'absent' }, { service: 'stopped' },
    { activation: 'drifted' }, { manifestFingerprint: null }, { serviceGeneration: 2 }]) {
    const bad = model();
    bad.start().seal({ ...envelope, receipt: { ...receipt, ...change } });
    assert.deepEqual(bad.events, ['typed', 'PROTOCOL']);
  }
  const refused = model();
  refused.start().seal({ status: 'refused', writes: 1, ambiguous: true });
  assert.deepEqual(refused.events, ['typed', 'seal']);
});
test('failed, changed, partial, timed-out or canceled observations cannot seal success', () => {
  for (const fault of [r => { r.status = 1; }, r => { r.error = Error('timeout'); },
    r => { r.signal = 'SIGTERM'; }, r => { r.stderr = Buffer.from('warning'); },
    r => { r.stdout = r.stdout.subarray(1); }, ...[['[]', '[1]'], ['148818217711', '0'],
      ['true', 'false'], ['running', 'dead'], ['157,101', '157,102']].map(([from, to]) =>
      r => { r.stdout = Buffer.from(r.stdout.toString().replace(from, to)); })]) {
    assert.throws(() => model(fault).start());
    const later = model((r, n) => { if (n === 2) fault(r); });
    later.start().seal(envelope);
    assert.deepEqual(later.events, ['typed', 'typed', 'PROTOCOL']);
  }
  for (const at of [1, 2]) assert.throws(() => model(undefined, at).start());
  for (const at of [3, 4]) {
    const late = model(undefined, at);
    late.start().seal(envelope);
    assert(!late.events.includes('seal'));
  }
});
