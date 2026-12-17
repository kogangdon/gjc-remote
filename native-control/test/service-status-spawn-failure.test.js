import assert from 'node:assert/strict';
import { ChildProcess, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rmdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createStatusOperationBudget } from '../src/service-status-budget.js';
import { runStatusActorSessionInternal } from '../src/service-status-session.js';

const TARGET = Object.freeze({ serviceKey: 'bot', component: 'bot', platform: 'linux', architecture: 'x64' });

function claimedBudget(t) {
  const owner = createStatusOperationBudget({ clock: process.hrtime.bigint });
  const budget = owner.claim();
  t.after(() => owner.dispose());
  return budget;
}

// Real ChildProcess spawn/exit/close evidence. No native modules, systemd or services.
for (const missing of ['both', 'worker', 'host']) {
  test(`status startup settles without inventing an exit when ${missing} cannot spawn`, { timeout: 10000 }, async (t) => {
    const dir = await mkdtemp(join(tmpdir(), 'gjc-status-spawn-'));
    t.after(() => rmdir(dir));
    const actors = {};
    for (const side of ['worker', 'host']) {
      const absent = missing === 'both' || missing === side;
      const child = spawn(absent ? join(dir, 'absent') : process.execPath,
        absent ? [] : ['-e', 'process.stdin.resume()'],
        { stdio: [side === 'worker' ? 'pipe' : 'ignore', 'pipe', 'pipe', 'pipe'] });
      actors[side] = child;
      t.after(() => { if (child.pid && child.exitCode === null && child.signalCode === null) child.kill(); });
    }
    const budget = claimedBudget(t);
    const outcome = await runStatusActorSessionInternal({ ...actors, nonce: randomBytes(16), budget, target: TARGET });
    assert.equal(outcome.ok, false);
    assert.equal(outcome.receipt, null);
    assert.equal(outcome.computationSettled, false);
    assert.equal(outcome.host.commandsForwarded, 0);
    assert.equal(outcome.worker.input.closeObserved, true);
    for (const side of ['worker', 'host']) {
      assert.ok(outcome[side].close);
      assert.equal(outcome[side].transport.closeObserved, true);
      if (missing === 'both' || missing === side) {
        assert.equal(outcome[side].error, true);
        assert.equal(outcome[side].exit, null);
      } else {
        assert.equal(outcome[side].exit.code, 0);
      }
    }
    assert.equal(outcome.failure.code, 'SERVICE_STATUS_SPAWN_FAILED');
    assert.equal(outcome.cleanupConfirmed, false);
  });
}

for (const failingSide of ['worker', 'host']) {
  test(`a started ${failingSide} retains real exit and close after an injected ordinary child error`, { timeout: 10000 }, async (t) => {
    const actors = {};
    const observed = {};
    const spawned = [];
    for (const side of ['worker', 'host']) {
      // IPC holds this inert child until the test releases it. Only the error
      // event below is injected; spawn, positive PID, exit and close are real.
      const child = spawn(process.execPath, ['-e',
        'process.on("message", () => { process.exitCode = Number(process.argv[1]); process.disconnect(); });',
        side === 'worker' ? '23' : '29'],
      { stdio: [side === 'worker' ? 'pipe' : 'ignore', 'pipe', 'pipe', 'pipe', 'ipc'] });
      actors[side] = child;
      t.after(() => { if (child.pid && child.exitCode === null && child.signalCode === null) child.kill(); });
      const evidence = observed[side] = { events: [], errors: [], exit: null, close: null };
      child.once('spawn', () => evidence.events.push('spawn'));
      child.on('error', (error) => { evidence.events.push('error'); evidence.errors.push(error); });
      child.once('exit', (code, signal) => {
        evidence.events.push('exit'); evidence.exit = { code, signal };
      });
      child.once('close', (code, signal) => {
        evidence.events.push('close'); evidence.close = { code, signaled: signal != null };
      });
      spawned.push(once(child, 'spawn'));
    }
    await Promise.all(spawned);
    for (const side of ['worker', 'host']) {
      assert.ok(actors[side] instanceof ChildProcess);
      assert.ok(Number.isInteger(actors[side].pid) && actors[side].pid > 0);
      assert.deepEqual(observed[side].events, ['spawn']);
      assert.equal(actors[side].exitCode, null);
      assert.equal(actors[side].signalCode, null);
    }
    const budget = claimedBudget(t);
    const child = actors[failingSide];
    const errorListeners = child.listenerCount('error');
    const pending = runStatusActorSessionInternal({ ...actors, nonce: randomBytes(16), budget, target: TARGET });
    assert.equal(child.listenerCount('error'), errorListeners + 1, 'session observes the error before injection');
    const injectedError = new Error('injected ordinary error on a successfully spawned child');
    child.emit('error', injectedError);
    assert.equal(observed[failingSide].errors[0], injectedError);
    assert.deepEqual(observed[failingSide].events, ['spawn', 'error']);
    assert.equal(budget.signal.aborted, true);
    assert.equal(budget.signal.reason.reason, 'PEER_LOSS');
    for (const actor of Object.values(actors)) actor.send('exit');
    const outcome = await pending;
    assert.equal(outcome.ok, false);
    assert.equal(outcome.receipt, null);
    assert.equal(outcome.computationSettled, false);
    assert.notEqual(outcome.failure.code, 'SERVICE_STATUS_SPAWN_FAILED');
    assert.deepEqual(outcome.failure, { phase: failingSide, code: 'SERVICE_STATUS_PEER_LOSS' });
    assert.equal(outcome.stop, 'PEER_LOSS');
    assert.equal(outcome.host.commandsForwarded, 0);
    assert.equal(outcome.worker.input.closeObserved, true);
    for (const side of ['worker', 'host']) {
      assert.deepEqual(observed[side].events, side === failingSide ?
        ['spawn', 'error', 'exit', 'close'] : ['spawn', 'exit', 'close']);
      assert.deepEqual(observed[side].errors, side === failingSide ? [injectedError] : []);
      assert.equal(outcome[side].error, side === failingSide);
      assert.deepEqual(observed[side].exit, { code: side === 'worker' ? 23 : 29, signal: null });
      assert.deepEqual(outcome[side].exit, observed[side].exit);
      assert.deepEqual(outcome[side].close, observed[side].close);
      assert.deepEqual(outcome[side].close, { code: observed[side].exit.code, signaled: false });
      assert.equal(outcome[side].stdoutEof, true);
      assert.equal(outcome[side].stderrEof, true);
      assert.equal(outcome[side].transport.closeObserved, true);
    }
    assert.equal(outcome.host.explicitlyClosed, false);
    assert.equal(outcome.cleanupConfirmed, false);
  });
}
