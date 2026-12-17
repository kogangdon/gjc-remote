import assert from 'node:assert/strict';
import { once } from 'node:events';
import test from 'node:test';
import { Worker, MessageChannel } from 'node:worker_threads';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { createStatusOperationBudget } from '../src/service-status-budget.js';

// Start the actual installed-layout bootstrap but never send START. No native
// seed, deployment policy, service account lookup or actor is needed for READY.
async function readyBootstrap(t) {
  const { port1, port2 } = new MessageChannel();
  const nonce = 'b'.repeat(32), generation = 'c'.repeat(64);
  const target = { component: 'bot', serviceKey: 'bot', platform: 'linux', architecture: process.arch };
  const roles = Object.fromEntries(Object.entries({ bot: 1, daemon: 2, management: 1000, recovery: 3, system: 0 })
    .map(([name, id]) => [name, { kind: 'uid', value: `uid:${id}` }]));
  const policy = { byteLength: 128, sha256: 'a'.repeat(64) };
  const binding = { generation, roles, managementGid: 1000, inventoryWrapperSha256: 'f'.repeat(64),
    privatePolicy: policy, canonicalPolicy: policy };
  const worker = new Worker(new URL('../src/service-linux-status-bootstrap.js', import.meta.url), {
    workerData: { protocol: 1, nonce, generation, target, binding, port: port2 }, transferList: [port2], execArgv: [],
  });
  t.after(() => { port1.close(); if (worker.threadId !== -1) return worker.terminate(); });
  const exit = once(worker, 'exit');
  const [event] = await Promise.race([once(port1, 'message'), exit.then(() => { throw new Error('bootstrap exited before READY'); })]);
  assert.deepEqual(event, { type: 'READY', nonce, generation, target });
  return { port1, exit, nonce, generation, target, roles };
}

const options = { skip: process.platform !== 'linux' || process.getuid() === 0, timeout: 12000 };
test('fixed bootstrap is inert through READY and handles pre-START port loss without service work', options, async (t) => {
  const { port1, exit } = await readyBootstrap(t);
  port1.close();
  assert.deepEqual(await exit, [1]);
});

test('real bootstrap accepts a stopped START without requiring the native seed', options, async (t) => {
  const { port1, exit, nonce, generation, target, roles } = await readyBootstrap(t);
  const owner = createStatusOperationBudget({ clock: () => 1n });
  t.after(() => owner.dispose());
  const budget = owner.claim();
  const shared = budget.transfer();
  budget.stop('CALLER_ABORT');
  // Worker exit and MessagePort delivery are independent event channels. A
  // clean exit may be observed first under load. Inspect all messages until
  // the port closes, just as the actual parent does, and still require exit 0.
  const messages = [];
  port1.on('message', (value) => messages.push(value));
  const portClosed = once(port1, 'close');
  port1.postMessage({ type: 'START', nonce, generation, target, ...shared,
    requestBytes: canonicalJsonBytes({ schemaVersion: 1, roles, target: { component: 'bot' } }) });
  const [code] = await Promise.all([exit, portClosed]);
  assert.deepEqual(code, [0]);
  assert.equal(messages.length, 1);
  const [terminal] = messages;
  assert.equal(terminal.type, 'TERMINAL');
  assert.equal(terminal.receipt.code, 'SERVICE_ABORTED');
  assert.equal(terminal.receipt.ambiguous, false);
  assert.deepEqual(terminal.writes, { state: 'confirmed', count: 0 });
});
