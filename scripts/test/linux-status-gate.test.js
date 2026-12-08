import assert from 'node:assert/strict';
import test from 'node:test';
import { evaluateGate, parseGuestResult } from '../linux-status-gate.mjs';

const config = Object.freeze({ root: '/trusted/project', checkout: '/opt/gjc', nodePath: '/opt/node/bin/node',
  absentDistro: 'absent-guest', managedDistro: 'managed-guest', managedScenario: 'running', managedUnitSha256: 'c'.repeat(64) });
const commit = 'a'.repeat(40);
const pass = (_cfg, _name, scenario) => ({ scenario, verdict: 'PASS', code: 'OK' });

test('guest evidence must be exactly one typed receipt from this invocation, commit and scenario', () => {
  const receipt = { schemaVersion: 1, kind: 'linux-status-verification', commit, scenario: 'absent', verdict: 'PASS', code: 'OK', uid: 1000 };
  const processResult = (v) => ({ stdout: `${JSON.stringify(v)}\n`, stderr: '', status: 0 });
  assert.deepEqual(parseGuestResult(processResult(receipt), commit, 'absent'), pass(null, null, 'absent'));
  for (const delta of [{ uid: 0 }, { extra: 1 }, { commit: 'b'.repeat(40) }, { scenario: 'running' }, { verdict: 'FAIL' }, { cliExit: 1 }, { code: ['OK'] }]) {
    assert.throws(() => parseGuestResult(processResult({ ...receipt, ...delta }), commit, 'absent'));
  }
  for (const delta of [{ status: 1 }, { signal: 'SIGTERM' }, { stderr: 'error' }, { stdout: '' }, { stdout: `${JSON.stringify(receipt)}\n{}\n` }]) {
    assert.throws(() => parseGuestResult({ ...processResult(receipt), ...delta }, commit, 'absent'));
  }
});

test('a current product refusal requests more work without running or crediting the managed case', () => {
  const probes = [];
  const r = evaluateGate(config, () => commit, (_cfg, name, scenario, head) => {
    probes.push([name, scenario, head]);
    return { scenario, verdict: 'FAIL', code: 'CLI_REFUSED', cliExit: 1, cliCode: 'SERVICE_UNSUPPORTED' };
  });
  assert.deepEqual(probes, [['absent-guest', 'absent', commit]]);
  assert.equal(r.state, 'CONTINUE');
  assert.equal(r.checks[0].cliCode, 'SERVICE_UNSUPPORTED');
});

test('empty fixture alone cannot complete A', () => {
  const r = evaluateGate({ ...config, managedDistro: undefined }, () => commit, pass);
  assert.equal(r.state, 'BLOCKED');
  assert.equal(r.code, 'MANAGED_FIXTURE_REQUIRED');
});

test('two fresh checks for separate fixtures are required every time', () => {
  const probes = [];
  function check(...args) { probes.push(args.slice(1)); return pass(...args); }
  for (const scenario of ['running', 'stopped']) {
    const r = evaluateGate({ ...config, managedScenario: scenario }, () => commit, check);
    assert.equal(r.state, 'COMPLETE');
    assert.deepEqual(r.checks.map(c => c.scenario), ['absent', scenario]);
  }
  assert.deepEqual(probes.map(p => p[1]), ['absent', 'running', 'absent', 'stopped']);
});

test('a changed commit invalidates even otherwise passing evidence', () => {
  let reads = 0;
  const r = evaluateGate(config, () => ++reads <= 2 ? commit : 'b'.repeat(40), pass);
  assert.equal(r.state, 'BLOCKED');
  assert.equal(r.code, 'HOST_HEAD_CHANGED');
});

test('a controlled failure in the second fixture cannot promote the first PASS', () => {
  for (const [verdict, state] of [['FAIL', 'CONTINUE'], ['BLOCKED', 'BLOCKED']]) {
    const r = evaluateGate(config, () => commit, (...args) => args[2] === 'absent' ? pass(...args) :
      { scenario: 'running', verdict, code: 'OBSERVATION_MISMATCH' });
    assert.equal(r.state, state);
    assert.deepEqual(r.checks.map(c => c.verdict), ['PASS', verdict]);
  }
});

test('ambiguous fixtures, invalid paths and unavailable execution fail closed', () => {
  for (const overrides of [{ managedDistro: 'ABSENT-GUEST' }, { checkout: '/opt/../other' }, { nodePath: 'node' }, { managedScenario: 'absent' }]) {
    const r = evaluateGate({ ...config, ...overrides }, assert.fail, assert.fail);
    assert.equal(r.code, 'INVALID_GATE_CONFIG');
    assert.equal(r.state, 'BLOCKED');
  }
  const r = evaluateGate(config, () => commit, () => { throw Error('raw local diagnostic'); });
  assert.equal(r.state, 'BLOCKED');
  assert.equal(r.code, 'GATE_ENVIRONMENT_ERROR');
  assert.ok(!JSON.stringify(r).includes('raw local diagnostic'));
});
