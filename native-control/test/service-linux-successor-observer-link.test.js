import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { createInterface } from 'node:readline';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import {
  createLinuxSuccessorObserverLink, LINUX_SUCCESSOR_OBSERVER_LINK_LIMITS as LIMITS,
} from '../src/service-linux-successor-observer-link.js';

const binding = { transactionId: 'tx-update', transactionNonce: 'b'.repeat(32), planBindingSha256: 'c'.repeat(64) };
const unknown = { code: 'SERVICE_PENDING', ambiguous: true };
const file = (value) => ({ bytes: canonicalJsonBytes(value) });
const journal = { head: file({ sequence: 6 }), pending: null,
  entries: [1, 2, 3, 4, 5, 6].map((sequence) => ({ sequence, ...file({ entry: sequence }) })) };

/** A stand-in helper; `answer(request)` returns the frames to send, or null to exit. */
function rig(answer, options = {}) {
  const helper = Object.assign(new EventEmitter(), { stdin: new PassThrough(), stdout: new PassThrough() });
  const requests = [];
  const input = createInterface({ input: helper.stdin });
  input.on('line', (line) => {
    const request = JSON.parse(line);
    requests.push(request);
    const { body, ...context } = request;
    const frames = answer(request);
    if (frames === null) { helper.stdout.end(); return; }
    for (const frame of frames) helper.stdout.write(`${canonicalJsonBytes({ ...context, ...frame })}\n`);
  });
  input.on('close', () => { helper.stdout.end(); helper.emit('exit', 0); });
  return { requests, link: createLinuxSuccessorObserverLink({ helper, binding, readJournal: () => journal, ...options }) };
}

function chunks(value, size) {
  const bytes = canonicalJsonBytes(value);
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  return Array.from({ length: Math.ceil(bytes.length / size) }, (_, part) => ({ part, offset: part * size,
    totalBytes: bytes.length, sha256, chunk: bytes.subarray(part * size, (part + 1) * size).toString('base64') }));
}

test('requests are numbered, bound to the transaction and answered in order', async () => {
  const chain = { headSha256: 'd'.repeat(64), records: [{ index: 0 }, { index: 1 }] };
  const { link, requests } = rig(({ operation }) => operation === 'readChain' ? chunks(chain, 7) : [{ body: { operation } }]);
  const [step, read, sealed] = await Promise.all([link.stepFence({ a: 1 }), link.readChain(), link.checkpoint({ b: 2 })]);
  assert.deepEqual([step, read, sealed], [{ operation: 'stepFence' }, chain, { operation: 'checkpoint' }]);
  assert.deepEqual(requests.map(({ sequence }) => sequence), [1, 2, 3]);
  assert.deepEqual(requests[0], { schemaVersion: 1, sequence: 1, operation: 'stepFence', ...binding, body: { a: 1 } });
  await link.close();
  await assert.rejects(link.stepFence({ a: 1 }), unknown);
  assert.equal(requests.length, 3);
});

test('retire carries the last four entries and repeats only while the observer waits', async () => {
  const waiting = { pending: true, retryable: true, phase: 'waiting-for-quiet', stopCommitment: 'e'.repeat(64) };
  const lost = { ...waiting, retryable: false, phase: 'acknowledgement-unknown' };
  const waits = [];
  const answers = [waiting, waiting, lost];
  const { link, requests } = rig(() => [{ body: answers.shift() }], { wait: async (ms) => { waits.push(ms); } });
  assert.deepEqual(await link.observerLink.retire({ stopCommitment: 'e'.repeat(64) }), lost);
  assert.deepEqual(waits, [LIMITS.retryMs, LIMITS.retryMs]);
  assert.equal(requests.length, 3);
  assert.deepEqual(requests[0].body, { stopCommitment: 'e'.repeat(64),
    journal: { head: { sequence: 6 }, tail: [3, 4, 5, 6].map((entry) => ({ entry })), pending: null } });

  let time = 0;
  const slow = rig(() => [{ body: waiting }], { now: () => time, wait: async () => { time += LIMITS.retireMs / 2; } });
  assert.deepEqual(await slow.link.observerLink.retire({ stopCommitment: 'e'.repeat(64) }), waiting);
  assert.equal(slow.requests.length, 3);
});

test('a controller that ends without closing its link still exits', () => {
  // The stand-in helper echoes each request, which is a valid answer frame.
  const source = `
import { spawn } from 'node:child_process';
import { createLinuxSuccessorObserverLink } from ${JSON.stringify(new URL('../src/service-linux-successor-observer-link.js', import.meta.url).href)};
const helper = spawn(process.execPath, ['-e', 'process.stdin.pipe(process.stdout)'], { stdio: ['pipe', 'pipe', 'inherit'] });
const link = createLinuxSuccessorObserverLink({ helper, binding: ${JSON.stringify(binding)}, readJournal() {} });
console.log(JSON.stringify(await link.checkpoint({ point: 'R1' })));
if (process.argv[1] === 'close') await link.close();
process.exitCode = 1;
`;
  for (const mode of ['leave', 'close']) {
    const run = spawnSync(process.execPath, ['--input-type=module', '-e', source, mode], { encoding: 'utf8', timeout: 20_000 });
    assert.deepEqual([run.status, run.signal, run.stdout], [1, null, '{"point":"R1"}\n'], run.stderr);
  }
});

test('a lost, foreign or damaged answer closes the link and is never sent again', async () => {
  const damaged = chunks({ records: [] }, 5);
  damaged[1] = { ...damaged[1], chunk: Buffer.from('other').toString('base64') };
  for (const [operation, answer] of [
    ['stepFence', () => null],
    ['stepFence', () => [{ sequence: 9, body: {} }]],
    ['stepFence', () => [{ transactionNonce: 'f'.repeat(32), body: {} }]],
    ['stepFence', () => [{ body: {}, extra: true }]],
    ['readChain', () => damaged],
  ]) {
    const { link, requests } = rig(answer);
    await assert.rejects(link[operation]({}), unknown);
    await assert.rejects(link.checkpoint({}), unknown);
    assert.equal(requests.length, 1);
  }
});
