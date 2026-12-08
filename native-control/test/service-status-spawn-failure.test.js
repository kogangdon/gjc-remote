import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtemp, rmdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createStatusOperationBudget } from '../src/service-status-budget.js';
import { runStatusActorSessionInternal } from '../src/service-status-session.js';

// Real ChildProcess event ordering only. No native modules, systemd or services.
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
    const budget = createStatusOperationBudget({ clock: process.hrtime.bigint, deadlineNs: process.hrtime.bigint() + 5000000000n });
    const outcome = await runStatusActorSessionInternal({ ...actors, nonce: randomBytes(16), budget });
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
    assert.equal(outcome.finalClock.state, 'not-observed');
  });
}
