import assert from 'node:assert/strict';
import test from 'node:test';
import { buildServiceStatusReceipt } from '@gjc-remote/shared/service-lifecycle-envelope';
import { finalizeLinuxStatusInternal } from '../src/service-linux-status-result.js';
import { createStatusOperationBudget } from '../src/service-status-budget.js';

function caseData() {
  const target = { component: 'bot', serviceKey: 'bot', platform: 'linux', architecture: 'x64' };
  const calls = [];
  const decision = { state: 'sealed' };
  const receipt = { status: 'ok', operation: 'status', writes: 0, receipt: buildServiceStatusReceipt({
    ...target, serviceGeneration: 0, manifestFingerprint: null, resourceProof: null, transactionFingerprint: null,
    ownership: 'absent', service: 'missing', activation: 'disabled-not-startable', tree: 'empty', startupEvidence: 'none',
    connectivityObservation: 'unknown', providerHealth: 'unknown', workspaceHealth: 'unknown', supervisorProvenance: 'not-applicable',
    recovery: 'clean', observedAtMs: 1,
  }) };
  const correlation = { nonce: 'ab'.repeat(16), generation: 'cd'.repeat(32), target };
  return { ...correlation, calls, retireSignalListener: () => true, owner: { dispose() { calls.push('dispose'); }, retire() { calls.push('retire'); },
    observeFinalClock() { calls.push('clock'); return { state: 'observed' }; } }, budget: { decision: () => decision },
    outer: { terminalValid: true, startState: 'possibly-sent', workerExitCode: 0, portClosed: true, stdoutRetired: true,
      stderrRetired: true, listenersRetired: true, transportFailed: false },
    terminal: { ...correlation, decision, receipt, cleanupConfirmed: true, retirementConfirmed: true,
      writes: { state: 'confirmed', count: 0 }, commands: { forwarded: 2, settled: 2, succeeded: 2, canceled: 0, nativeUnknown: false } } };
}

test('two correlated successful reads and complete retirement permit exactly one final observation', () => {
  const data = caseData();
  assert.deepEqual(finalizeLinuxStatusInternal(data), { receipt: data.terminal.receipt, exitCode: 0 });
  assert.deepEqual(data.calls, ['dispose', 'retire', 'clock']);
});

for (const [field, value] of Object.entries({ workerExitCode: 3, portClosed: false, stdoutRetired: false, stderrRetired: false,
  listenersRetired: false, terminalValid: false, transportFailed: true, startState: 'not-sent' })) {
  test(`parent ${field} uncertainty rejects success and prevents final sampling`, () => {
    const data = caseData(); data.outer[field] = value;
    const result = finalizeLinuxStatusInternal(data);
    assert.equal(result.exitCode, 1); assert.equal(result.receipt.ambiguous, true);
    assert.deepEqual(data.calls, ['dispose']);
  });
}

for (const [field, value] of Object.entries({ forwarded: 0, settled: 1, succeeded: 1, canceled: 1, nativeUnknown: true })) {
  test(`public receipt requires real manager evidence (${field})`, () => {
    const data = caseData(); data.terminal.commands[field] = value;
    assert.equal(finalizeLinuxStatusInternal(data).receipt.status, 'refused');
  });
}

test('worker loss preserves only trusted write lower bound and never substitutes a clean zero', () => {
  const data = caseData(); data.outer.terminalValid = false; data.terminal = null; data.knownWrites = 7;
  const result = finalizeLinuxStatusInternal(data);
  assert.equal(result.receipt.writes, 7); assert.equal(result.receipt.ambiguous, true); assert.equal(result.exitCode, 1);
});

test('failure after the first correlated refusal preserves its code and cumulative lower bound', () => {
  const data = caseData();
  data.outer.terminalValid = false; data.outer.transportFailed = true;
  data.knownWrites = 5;
  data.terminal.receipt = { status: 'refused', operation: 'status', code: 'SERVICE_STALE', message: 'service state is stale', writes: 3, ambiguous: true };
  data.terminal.writes = { state: 'unknown', count: 3 };
  const result = finalizeLinuxStatusInternal(data);
  assert.equal(result.receipt.code, 'SERVICE_STALE');
  assert.equal(result.receipt.writes, 5); assert.equal(result.receipt.ambiguous, true);
  assert.deepEqual(data.calls, ['dispose']);
});

test('a throwing main signal-listener removal preserves the first refusal and its known lower bound', () => {
  const data = caseData();
  let attempts = 0;
  data.retireSignalListener = () => { attempts++; throw new Error('remove failed'); };
  data.terminal.receipt = { status: 'refused', operation: 'status', code: 'SERVICE_STALE', message: 'service state is stale', writes: 4, ambiguous: true };
  data.terminal.writes = { state: 'unknown', count: 4 };
  const result = finalizeLinuxStatusInternal(data);
  assert.equal(result.receipt.code, 'SERVICE_STALE'); assert.equal(result.receipt.writes, 4);
  assert.equal(result.receipt.ambiguous, true); assert.equal(attempts, 1);
  assert.deepEqual(data.calls, ['dispose']);
});

test('a validly shaped receipt for another target and a terminal for another generation do not grant success', () => {
  for (const field of ['generation', 'nonce', 'target']) {
    const data = caseData();
    data[field] = field === 'target' ? { ...data.target, architecture: 'arm64' } : '0'.repeat(data[field].length);
    const result = finalizeLinuxStatusInternal(data);
    assert.equal(result.receipt.status, 'refused');
    assert.equal(result.receipt.ambiguous, true);
    assert.deepEqual(data.calls, ['dispose']);
  }
});

test('unknown native closure or failed final sample cannot be released as a successful observation', () => {
  const data = caseData();
  data.terminal.commands.nativeUnknown = true;
  assert.equal(finalizeLinuxStatusInternal(data).receipt.status, 'refused');
  assert.deepEqual(data.calls, ['dispose']);
  const retry = caseData();
  retry.owner.observeFinalClock = () => { retry.calls.push('clock'); throw new Error('unavailable'); };
  assert.equal(finalizeLinuxStatusInternal(retry).receipt.status, 'refused');
  assert.deepEqual(retry.calls, ['dispose', 'retire', 'clock']);
});

for (const [reason, exitCode] of [['SIGINT', 130], ['SIGTERM', 143], ['DEADLINE', 1], ['CALLER_ABORT', 1], ['H_SIGNAL', 1]]) {
  test(`orderly ${reason} keeps the proven zero-write refusal`, () => {
    const data = caseData(); data.terminal.decision = { state: 'stopped', reason }; data.budget.decision = () => data.terminal.decision;
    const receipt = { status: 'refused', operation: 'status', code: 'SERVICE_ABORTED', message: 'service operation aborted', writes: 0, ambiguous: false };
    data.terminal.receipt = receipt;
    assert.deepEqual(finalizeLinuxStatusInternal(data), { receipt, exitCode });
  });
}

test('a stopped bootstrap before any actor claim needs no final actor timestamp to confirm zero writes', () => {
  const data = caseData();
  let samples = 0;
  data.owner = createStatusOperationBudget({ clock: () => BigInt(++samples) });
  data.budget = data.owner.claim();
  data.budget.stop('CALLER_ABORT');
  data.terminal.decision = data.budget.decision();
  data.terminal.receipt = { status: 'refused', operation: 'status', code: 'SERVICE_ABORTED',
    message: 'service operation aborted', writes: 0, ambiguous: false };
  data.terminal.commands = { forwarded: 0, settled: 0, succeeded: 0, canceled: 0, nativeUnknown: false };
  assert.deepEqual(finalizeLinuxStatusInternal(data), { receipt: data.terminal.receipt, exitCode: 1 });
  assert.equal(samples, 1);
});
