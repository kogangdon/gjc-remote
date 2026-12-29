import test from 'node:test';
import assert from 'node:assert/strict';
import { PassThrough, Readable, Writable } from 'node:stream';
import { EventEmitter } from 'node:events';
import { spawnSync } from 'node:child_process';
import { copyFile, cp, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';
import { canonicalJson, canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { linuxSuccessorInstallation } from '../src/service-linux-successor-installation.js';
import { buildServiceStatusReceipt } from '@gjc-remote/shared/service-lifecycle-envelope';
import { REQUEST_LIMITS, parseServiceRequest, serviceReceiptBytes } from '../src/service-cli.js';
import { CONTROLLER_ROOT, FIRST_INSTALL_TARGET, GENERATION_ROOT } from '../src/service-linux-first-install-config.js';
import { FIRST_INSTALL_MANIFEST } from '../src/service-linux-install-candidate.js';
import {
  EXIT_CODES, acquireLinuxSuccessorInstallationInternal, beginServiceOutputInternal, createServiceInputGuardInternal,
  readBoundedStdin, runServiceEntrypoint,
} from '../src/service-entrypoint-runtime.js';

const roles = {
  management: { kind: 'uid', value: 'uid:1000' },
  bot: { kind: 'uid', value: 'uid:1001' },
  recovery: { kind: 'uid', value: 'uid:1002' },
  daemon: { kind: 'uid', value: 'uid:1003' },
  system: { kind: 'uid', value: 'uid:0' },
};
const request = { schemaVersion: 1, target: { component: 'bot' }, roles };
const status = {
  ...buildServiceStatusReceipt({
    component: 'bot', serviceKey: 'bot', platform: 'linux', architecture: 'x64',
    serviceGeneration: 0, manifestFingerprint: null, resourceProof: null, transactionFingerprint: null,
    ownership: 'absent', service: 'missing', activation: 'disabled-not-startable', tree: 'empty',
    startupEvidence: 'none', connectivityObservation: 'unknown', providerHealth: 'unknown', workspaceHealth: 'unknown',
    supervisorProvenance: 'not-applicable', recovery: 'clean', observedAtMs: 1,
  }),
  writes: 0,
};
const capture = () => {
  const chunks = [];
  const stream = new Writable({ write(chunk, _encoding, callback) { chunks.push(Buffer.from(chunk)); callback(); } });
  return { stream, output: () => Buffer.concat(chunks).toString('utf8') };
};

test('the installed Linux command dispatches status when invoked by name through a bin symlink',
  { skip: process.platform !== 'linux' }, async (t) => {
    const bin = await mkdtemp(join(tmpdir(), 'gjc-service-bin-'));
    t.after(() => rm(bin, { recursive: true, force: true }));
    const pkg = new URL('../package.json', import.meta.url);
    const name = 'gjc-remote-service';
    const target = JSON.parse(await readFile(pkg, 'utf8')).bin[name];
    await symlink(fileURLToPath(new URL(target, pkg)), join(bin, name));
    const child = spawnSync(name, ['status'], {
      cwd: bin, env: { PATH: `${bin}:${dirname(process.execPath)}` },
      input: '{}', encoding: 'utf8', timeout: 5000, maxBuffer: 65536,
    });
    assert.ifError(child.error);
    assert.equal(child.stderr, '');
    assert.equal(child.status, EXIT_CODES.usage);
    const receipt = JSON.parse(child.stdout);
    assert.equal(receipt.operation, 'status');
    assert.equal(receipt.code, 'SERVICE_INVALID');
    assert.equal(receipt.writes, 0);
    assert.equal(child.stdout, `${canonicalJson(receipt)}\n`);
  });

for (const order of ['callback-first', 'drain-first']) {
  test(`output requires callback and drain with backpressure (${order})`, async () => {
    const stream = new EventEmitter();
    let callback;
    let writes = 0;
    stream.write = (bytes, done) => {
      assert.equal(bytes.toString(), 'receipt');
      callback = done;
      writes += 1;
      return false;
    };
    let settled = false;
    const lease = beginServiceOutputInternal(stream, Buffer.from('receipt'));
    const pending = lease.completion.then(() => { settled = true; });
    assert.equal(Object.isFrozen(lease), true);
    assert.equal(Object.isFrozen(lease.evidence), true);
    if (order === 'callback-first') callback();
    else stream.emit('drain');
    await Promise.resolve();
    assert.equal(settled, false);
    if (order === 'callback-first') stream.emit('drain');
    else callback();
    await pending;
    await lease.ownershipSettled;
    assert.equal(lease.evidence.callbackObserved, true);
    assert.equal(lease.evidence.drain, 'observed');
    assert.equal(lease.evidence.retirement, 'confirmed');
    assert.equal(writes, 1);
    for (const event of ['error', 'close', 'drain']) assert.equal(stream.listenerCount(event), 0);
  });
}

for (const mode of ['throw', 'callback-then-throw', 'callback-error', 'error-event', 'close-event']) {
  test(`output ${mode} fails without retry and preserves caller listeners`, async () => {
    const stream = new EventEmitter();
    const caller = () => {};
    for (const event of ['error', 'close', 'drain']) stream.on(event, caller);
    let writes = 0;
    let finishWrite;
    stream.write = (_bytes, callback) => {
      finishWrite = callback;
      writes += 1;
      if (mode === 'callback-then-throw') callback();
      if (mode === 'throw' || mode === 'callback-then-throw') throw new Error('private-output-error');
      if (mode === 'callback-error') callback(new Error('private-output-error'));
      else stream.emit(mode === 'error-event' ? 'error' : 'close', new Error('private-output-error'));
      return true;
    };
    const lease = beginServiceOutputInternal(stream, Buffer.from('receipt'));
    let retired = false;
    void lease.ownershipSettled.then(() => { retired = true; });
    await assert.rejects(lease.completion, /^Error: service output failed$/);
    assert.equal(writes, 1);
    if (['throw', 'error-event', 'close-event'].includes(mode)) {
      assert.equal(retired, false, 'failure/throw is not callback proof');
      assert.equal(lease.evidence.callbackObserved, false);
      assert.equal(lease.evidence.retirement, mode === 'throw' ? 'uncertain' : 'pending');
      for (const event of ['error', 'close', 'drain']) assert.equal(stream.listenerCount(event), 2);
      stream.emit('error', Object.freeze(new Error('late frozen failure')));
      finishWrite();
      assert.equal(retired, false, 'callback release still requires the terminal turn');
    }
    await lease.ownershipSettled;
    assert.equal(lease.evidence.callbackObserved, true);
    assert.equal(lease.evidence.retirement, 'confirmed');
    for (const event of ['error', 'close', 'drain']) assert.deepEqual(stream.listeners(event), [caller]);
  });
}

test('output waits for an absent callback instead of fabricating acceptance', async () => {
  const stream = new EventEmitter();
  stream.write = () => true;
  let settled = false;
  const lease = beginServiceOutputInternal(stream, Buffer.from('receipt'));
  const pending = lease.completion.finally(() => { settled = true; });
  await Promise.resolve();
  assert.equal(settled, false);
  stream.emit('close');
  await assert.rejects(pending, /service output failed/);
  assert.equal(lease.evidence.retirement, 'pending');
  assert.equal(lease.evidence.callbackObserved, false);
  for (const event of ['error', 'close', 'drain']) assert.equal(stream.listenerCount(event), 1);
});

test('real writable callback error does not escape as an unhandled error event', async () => {
  const stream = new Writable({ write(_bytes, _encoding, callback) { callback(new Error('EPIPE')); } });
  const lease = beginServiceOutputInternal(stream, Buffer.from('receipt'));
  await assert.rejects(lease.completion, /service output failed/);
  await lease.ownershipSettled;
});

test('microtask writable callback error retains the error listener through deferred emission', async () => {
  const stream = new Writable({
    write(_bytes, _encoding, callback) { queueMicrotask(() => callback(new Error('EPIPE'))); },
  });
  const lease = beginServiceOutputInternal(stream, Buffer.from('receipt'));
  await assert.rejects(lease.completion, /service output failed/);
  await lease.ownershipSettled;
  for (const event of ['error', 'close', 'drain']) assert.equal(stream.listenerCount(event), 0);
});

for (const terminal of ['error', 'close']) {
  test(`real writable retains callback ownership after early ${terminal}`, async () => {
    let releaseWrite, callbacks = 0;
    const stream = new Writable({ highWaterMark: 1, write(_bytes, _encoding, callback) { releaseWrite = callback; } });
    const foreign = () => {};
    for (const event of ['error', 'close', 'drain']) stream.on(event, foreign);
    const realWrite = stream.write;
    stream.write = function(bytes, callback) {
      return realWrite.call(this, bytes, (error) => { callbacks += 1; callback(error); });
    };
    const lease = beginServiceOutputInternal(stream, Buffer.from('receipt'));
    const failure = assert.rejects(lease.completion, /^Error: service output failed$/);
    let retired = false;
    void lease.ownershipSettled.then(() => { retired = true; });
    const initial = Object.freeze(new Error('initial output failure'));
    if (terminal === 'close') {
      const closed = new Promise((resolve) => stream.once('close', resolve));
      stream.destroy(); // Only the test owner closes its Writable.
      await closed;
    } else stream.emit('error', initial);
    await failure;
    assert.equal(callbacks, 0, 'real public Writable callback is still owed');
    assert.equal(retired, false);
    const pendingEvidence = lease.evidence;
    assert.equal(pendingEvidence.callbackObserved, false);
    assert.equal(pendingEvidence.drain, 'terminal-unavailable');
    assert.equal(pendingEvidence.retirement, 'pending');
    for (const event of ['error', 'close', 'drain']) assert.equal(stream.listenerCount(event), 2);
    const late = Object.freeze(new Error('late output failure'));
    stream.emit('error', late);
    releaseWrite(initial);
    assert.equal(retired, false, 'listener removal must remain deferred after actual callback');
    await lease.ownershipSettled;
    assert.equal(callbacks, 1);
    assert.equal(lease.evidence.callbackObserved, true);
    assert.equal(lease.evidence.drain, 'terminal-unavailable', 'no drain was observed');
    assert.equal(lease.evidence.retirement, 'confirmed');
    assert.equal(pendingEvidence.retirement, 'pending', 'frozen snapshots do not mutate');
    assert.equal(Object.isFrozen(lease.evidence), true);
    for (const event of ['error', 'close', 'drain']) assert.deepEqual(stream.listeners(event), [foreign]);
    assert.equal(late.message, 'late output failure');
  });
}

for (const outcome of ['return', 'throw']) {
  test(`callback before write ${outcome} retains guards through nextTick and microtask errors`, async () => {
    const stream = new EventEmitter();
    stream.write = (_bytes, callback) => {
      callback();
      for (const event of ['error', 'close', 'drain']) assert.equal(stream.listenerCount(event), 1);
      process.nextTick(() => stream.emit('error', Object.freeze(new Error('nextTick failure'))));
      queueMicrotask(() => process.nextTick(() => stream.emit('error', Object.freeze(new Error('microtask failure')))));
      if (outcome === 'throw') throw Object.freeze(new Error('write threw after callback'));
      return true;
    };
    const lease = beginServiceOutputInternal(stream, Buffer.from('receipt'));
    assert.equal(lease.evidence.callbackObserved, true);
    assert.equal(lease.evidence.listenersRemoved, false);
    await assert.rejects(lease.completion, /service output failed/);
    await lease.ownershipSettled;
    assert.equal(lease.evidence.retirement, 'confirmed');
    for (const event of ['error', 'close', 'drain']) assert.equal(stream.listenerCount(event), 0);
  });
}

test('a throw without callback remains uncertain; a closed stream without a write owes no callback', async () => {
  const thrown = new EventEmitter();
  thrown.write = () => { throw Object.freeze(new Error('private throw')); };
  const uncertain = beginServiceOutputInternal(thrown, Buffer.from('receipt'));
  let retired = false;
  void uncertain.ownershipSettled.then(() => { retired = true; });
  await assert.rejects(uncertain.completion, /service output failed/);
  thrown.emit('close');
  await new Promise(setImmediate);
  assert.equal(retired, false);
  assert.equal(uncertain.evidence.callback, 'uncertain');
  assert.equal(uncertain.evidence.callbackObserved, false);
  assert.equal(uncertain.evidence.retirement, 'uncertain');
  const closed = new EventEmitter();
  closed.closed = true;
  closed.write = () => assert.fail('a closed output must not be written');
  const absent = beginServiceOutputInternal(closed, Buffer.from('receipt'));
  await assert.rejects(absent.completion, /service output failed/);
  await absent.ownershipSettled;
  assert.equal(absent.evidence.writeInvoked, false);
  assert.equal(absent.evidence.callback, 'not-owed');
  assert.equal(absent.evidence.drain, 'not-required');
  assert.equal(absent.evidence.retirement, 'confirmed');
});

test('terminal failure after callback leaves required drain unavailable, not observed', async () => {
  const stream = new EventEmitter();
  stream.write = (_bytes, callback) => { callback(); return false; };
  const lease = beginServiceOutputInternal(stream, Buffer.from('receipt'));
  let completed = false;
  const completion = lease.completion.finally(() => { completed = true; });
  await Promise.resolve();
  assert.equal(completed, false, 'callback alone is not backpressure acceptance');
  assert.equal(lease.evidence.callbackObserved, true);
  assert.equal(lease.evidence.drain, 'pending');
  stream.emit('close');
  await assert.rejects(completion, /service output failed/);
  await lease.ownershipSettled;
  assert.equal(lease.evidence.callbackObserved, true);
  assert.equal(lease.evidence.drain, 'terminal-unavailable');
  assert.equal(lease.evidence.retirement, 'confirmed', 'unavailable drain need not retain an already observed callback');
});

for (const event of ['error', 'close', 'drain']) {
  test(`partial output registration rollback at ${event} removes only owned listeners`, async () => {
    const stream = new EventEmitter();
    const foreign = () => {};
    for (const name of ['error', 'close', 'drain']) stream.on(name, foreign);
    const realOn = stream.on;
    stream.on = function(name, listener) {
      realOn.call(this, name, listener);
      if (name === event) throw 0;
      return this;
    };
    stream.write = () => assert.fail('registration failure must precede write');
    const lease = beginServiceOutputInternal(stream, Buffer.from('receipt'));
    await assert.rejects(lease.completion, /^Error: service output failed$/);
    await lease.ownershipSettled;
    assert.equal(lease.evidence.callback, 'not-owed');
    assert.equal(lease.evidence.retirement, 'confirmed');
    for (const name of ['error', 'close', 'drain']) assert.deepEqual(stream.listeners(name), [foreign]);
  });
}

for (const registrationFailure of [false, true]) {
  test(`output listener removal failure is diagnostic only (registration failure=${registrationFailure})`, async () => {
    const stream = new EventEmitter();
    const primary = Object.freeze(new Error('removal failed'));
    const unhandled = [];
    const onUnhandled = (error) => unhandled.push(error);
    process.on('unhandledRejection', onUnhandled);
    try {
      const foreign = () => {};
      for (const event of ['error', 'close', 'drain']) stream.on(event, foreign);
      const realOn = stream.on;
      const realRemove = stream.removeListener;
      if (registrationFailure) stream.on = function(event, listener) {
        realOn.call(this, event, listener);
        if (event === 'close') throw 0;
        return this;
      };
      stream.removeListener = function(event, listener) {
        if (event === 'error' && listener !== foreign) throw primary;
        return realRemove.call(this, event, listener);
      };
      stream.write = (_bytes, callback) => { callback(); return true; };
      const lease = beginServiceOutputInternal(stream, Buffer.from('receipt'));
      let retired = false;
      void lease.ownershipSettled.then(() => { retired = true; });
      if (registrationFailure) await assert.rejects(lease.completion, /service output failed/);
      else await lease.completion; // PHYSICAL diagnostics cannot relabel logical success.
      stream.emit('error', Object.freeze(new Error('late guarded error')));
      await new Promise(setImmediate);
      assert.equal(retired, false);
      assert.equal(lease.evidence.retirement, 'uncertain');
      assert.equal(lease.evidence.removalFailed, true);
      assert.equal(lease.evidence.listenersRemoved, false);
      assert.equal(stream.listenerCount('error'), 2);
      for (const event of ['close', 'drain']) assert.deepEqual(stream.listeners(event), [foreign]);
      assert.deepEqual(unhandled, []);
      assert.equal(Object.isFrozen(primary), true);
    } finally {
      process.removeListener('unhandledRejection', onUnhandled);
    }
  });
}

for (const failedEvent of ['close', 'drain']) {
  test(`output ${failedEvent} removal failure retains the exact terminal error guard`, async (t) => {
    const stream = new Writable({ autoDestroy: false, write(_bytes, _encoding, callback) { callback(); } });
    const foreign = () => {};
    for (const event of ['close', 'drain']) stream.on(event, foreign);
    const realRemove = stream.removeListener;
    stream.removeListener = function(event, listener) {
      if (event === failedEvent && listener !== foreign) throw Object.freeze(new Error('injected removal failure'));
      return realRemove.call(this, event, listener);
    };
    t.after(() => { stream.removeListener = realRemove; stream.destroy(); });
    const lease = beginServiceOutputInternal(stream, Buffer.from('receipt'));
    const ownedError = stream.listeners('error')[0];
    let retired = false;
    void lease.ownershipSettled.then(() => { retired = true; });
    await lease.completion;
    assert.equal(stream.listeners('error').includes(ownedError), true);
    assert.doesNotThrow(() => stream.emit('error', Object.freeze(new Error('late terminal error'))));
    await lease.completion; // Physical uncertainty cannot relabel accepted output.
    assert.equal(lease.evidence.callbackObserved, true);
    assert.equal(lease.evidence.retirement, 'uncertain');
    assert.equal(lease.evidence.listenersRemoved, false);
    assert.equal(retired, false);
    for (const event of ['close', 'drain']) assert.ok(stream.listeners(event).includes(foreign));
  });
}

test('partial output failure retains the computation receipt and never writes a fallback', async () => {
  const stream = new EventEmitter();
  const chunks = [];
  stream.write = (bytes, callback) => {
    chunks.push(bytes.subarray(0, 7));
    callback(new Error('EPIPE'));
    return false;
  };
  const result = await runServiceEntrypoint({
    argv: ['status'], input: canonicalJsonBytes(request), stdout: stream,
    lifecycle: { status: async () => status }, platform: 'linux', architecture: 'x64',
  });
  assert.equal(result.receipt.status, 'ok');
  assert.equal(result.delivery, 'failed');
  assert.equal(result.exitCode, EXIT_CODES.refused);
  assert.equal(chunks.length, 1);
  assert.equal(chunks[0].length, 7);
});

test('a signal during output does not relabel sealed computation', async () => {
  const abort = new AbortController();
  const stream = new EventEmitter();
  stream.write = (_bytes, callback) => {
    abort.abort('SIGTERM');
    callback();
    return true;
  };
  const result = await runServiceEntrypoint({
    argv: ['status'], input: Buffer.from('{}'), stdout: stream,
    signal: abort.signal, platform: 'linux', architecture: 'x64',
  });
  assert.equal(result.receipt.code, 'SERVICE_INVALID');
  assert.equal(result.exitCode, EXIT_CODES.usage);
  assert.equal(result.delivery, 'accepted');
});

test('entrypoint emits one canonical bounded receipt and routes operation', async () => {
  const captured = capture();
  let calls = 0;
  let authorityReads = 0;
  const result = await runServiceEntrypoint({
    argv: ['status'], input: canonicalJsonBytes(request), stdout: captured.stream,
    platform: 'linux', architecture: 'x64',
    lifecycle: { status: async () => { calls += 1; return status; } },
    lifecycleOptions: new Proxy({}, { get() { authorityReads += 1; throw new Error('unused authority'); } }),
  });
  assert.equal(result.exitCode, EXIT_CODES.ok);
  assert.equal(calls, 1);
  assert.equal(authorityReads, 0);
  const text = captured.output();
  assert.equal(text.split('\n').filter(Boolean).length, 1);
  assert.equal(text, `${canonicalJson(result.receipt)}\n`);
});

test('TTY input refuses without dispatch', async () => {
  const captured = capture();
  let calls = 0;
  const result = await runServiceEntrypoint({
    argv: ['status'], stdin: { isTTY: true }, stdout: captured.stream,
    platform: 'linux', architecture: 'x64',
    lifecycle: { status: async () => { calls += 1; return {}; } },
  });
  assert.equal(result.exitCode, EXIT_CODES.usage);
  assert.equal(calls, 0);
  assert.match(captured.output(), /SERVICE_INVALID/);
});

test('oversized stdin is refused before lifecycle construction', async () => {
  const captured = capture();
  let constructed = false;
  const result = await runServiceEntrypoint({
    argv: ['install'], input: Buffer.alloc(256 * 1024 + 1), stdout: captured.stream,
    lifecycle: new Proxy({}, { get() { constructed = true; return undefined; } }),
    platform: 'linux', architecture: 'x64',
  });
  assert.equal(result.exitCode, EXIT_CODES.usage);
  assert.equal(constructed, false);
  assert.match(captured.output(), /SERVICE_INVALID/);
});

for (const [name, chunks] of [
  ['one chunk', [Buffer.alloc(REQUEST_LIMITS.maxBytes + 1, 'x')]],
  ['multiple chunks', [Buffer.alloc(REQUEST_LIMITS.maxBytes - 1, 'x'), Buffer.from('x'), Buffer.from('x')]],
  ['multibyte string chunk', [Buffer.alloc(REQUEST_LIMITS.maxBytes - 1, 'x'), 'é']],
]) {
  test(`streamed oversized stdin (${name}) emits one canonical refusal before dispatch`, async () => {
    const captured = capture();
    const secret = 'servicePassword=streamed-secret';
    chunks[0].write(secret);
    let reads = 0;
    let authorityReads = 0;
    const sentinel = new Proxy({}, { get() { authorityReads += 1; throw new Error('authority must not be read'); } });
    async function* stdin() {
      for (const chunk of chunks) {
        reads += 1;
        yield chunk;
      }
    }
    const stream = Readable.from(stdin(), { objectMode: false });
    const result = await runServiceEntrypoint({
      argv: ['install'], stdin: stream, stdout: captured.stream,
      lifecycle: sentinel, lifecycleOptions: sentinel, platform: 'win32', architecture: 'x64',
    });
    const expected = {
      status: 'refused', operation: 'service', code: 'SERVICE_INVALID',
      message: 'service request is invalid', writes: 0, ambiguous: false,
    };
    assert.equal(result.exitCode, 64);
    assert.deepEqual(result.receipt, expected);
    assert.equal(captured.output(), `${canonicalJson(expected)}\n`);
    assert.equal(captured.output().includes(secret), false);
    assert.equal(reads, chunks.length);
    assert.equal(authorityReads, 0);
    assert.throws(() => serviceReceiptBytes({ ...expected, message: 'service operation failed' }), { code: 'SERVICE_INVALID' });
  });
}

for (const size of [REQUEST_LIMITS.maxBytes - 1, REQUEST_LIMITS.maxBytes]) {
  test(`streamed stdin preserves all ${size} bytes at the request boundary`, async () => {
    const bytes = Buffer.alloc(size, 'x');
    async function* stdin() {
      yield bytes.subarray(0, size - 1);
      yield bytes.subarray(size - 1);
    }
    const result = await readBoundedStdin(Readable.from(stdin(), { objectMode: false }));
    assert.deepEqual(result, { bytes, isTTY: false });
  });
}

for (const partial of [false, true]) {
  test(`stdin read error ${partial ? 'after a chunk' : 'before any chunk'} emits a canonical IO refusal`, async () => {
    const captured = capture();
    const secret = 'servicePassword=unreadable-secret';
    let authorityReads = 0;
    const sentinel = new Proxy({}, { get() { authorityReads += 1; throw new Error('authority must not be read'); } });
    async function* stdin() {
      if (partial) yield Buffer.from(secret);
      throw new Error(secret);
    }
    const result = await runServiceEntrypoint({
      argv: ['install'], stdin: Readable.from(stdin(), { objectMode: false }), stdout: captured.stream,
      lifecycle: sentinel, lifecycleOptions: sentinel, platform: 'win32', architecture: 'x64',
    });
    const expected = {
      status: 'refused', operation: 'service', code: 'SERVICE_IO_FAILED',
      message: 'service operation failed', writes: 0, ambiguous: false,
    };
    assert.equal(result.exitCode, EXIT_CODES.refused);
    assert.deepEqual(result.receipt, expected);
    assert.equal(captured.output(), `${canonicalJson(expected)}\n`);
    assert.equal(captured.output().includes(secret), false);
    assert.equal(authorityReads, 0);
  });
}

test('silent borrowed stdin aborts without destroying the stream or removing caller listeners', async () => {
  const stream = new PassThrough();
  const abort = new AbortController();
  const caller = () => {};
  const events = ['readable', 'end', 'error', 'close'];
  for (const event of events) stream.on(event, caller);
  const pending = readBoundedStdin(stream, 8, abort.signal);
  stream.write(Buffer.from('abc'));
  abort.abort();
  await assert.rejects(pending, { code: 'SERVICE_ABORTED' });
  assert.equal(stream.destroyed, false);
  for (const event of events) assert.deepEqual(stream.listeners(event), [caller]);
  stream.destroy();
});

test('already aborted stdin is not read and emits a refusal without authority construction', async () => {
  const stream = new PassThrough();
  const abort = new AbortController();
  abort.abort();
  let reads = 0;
  stream.read = () => { reads += 1; throw new Error('must not read'); };
  const captured = capture();
  const result = await runServiceEntrypoint({
    argv: ['status'], stdin: stream, stdout: captured.stream, signal: abort.signal, signalName: 'SIGINT',
    lifecycle: new Proxy({}, { get() { throw new Error('must not inspect authority'); } }),
    platform: 'linux', architecture: 'x64',
  });
  assert.equal(result.receipt.code, 'SERVICE_ABORTED');
  assert.equal(result.exitCode, EXIT_CODES.interrupted);
  assert.equal(reads, 0);
  assert.equal(stream.destroyed, false);
  assert.equal(captured.output(), `${canonicalJson(result.receipt)}\n`);
  stream.destroy();
});

test('oversized borrowed stdin reads only limit plus one byte and leaves unread bytes intact', async () => {
  const stream = new PassThrough();
  stream.write(Buffer.from('abcdefghijk'));
  assert.deepEqual(await readBoundedStdin(stream, 4), { bytes: null, tooLarge: true, isTTY: false });
  assert.equal(stream.destroyed, false);
  assert.equal(stream.read().toString(), 'fghijk');
  for (const event of ['readable', 'end', 'error', 'close']) assert.equal(stream.listenerCount(event), 0);
  stream.destroy();
});

test('borrowed stdin premature close refuses rather than accepting partial input', async () => {
  const stream = new PassThrough();
  const pending = readBoundedStdin(stream);
  stream.write(Buffer.from('partial'));
  stream.destroy();
  await assert.rejects(pending, /service input failed/);
  for (const event of ['readable', 'end', 'error', 'close']) assert.equal(stream.listenerCount(event), 0);
});

for (const limit of [0, -1, 1.5, NaN, Infinity, REQUEST_LIMITS.maxBytes + 1]) {
  test(`stdin rejects invalid byte limit ${limit} before reading`, async () => {
    const stream = new PassThrough();
    await assert.rejects(readBoundedStdin(stream, limit), TypeError);
    assert.equal(stream.eventNames().includes('readable'), false);
    assert.equal(stream.destroyed, false);
    stream.destroy();
  });
}

test('stdin accepts the minimum byte limit without destroying a borrowed stream', async () => {
  const stream = new PassThrough({ autoDestroy: false });
  stream.end(Buffer.from('x'));
  assert.deepEqual(await readBoundedStdin(stream, 1), { bytes: Buffer.from('x'), isTTY: false });
  assert.equal(stream.destroyed, false);
  stream.destroy();
});

for (const architecture of ['x64', 'arm64']) {
  test(`Linux ${architecture} without a production host refuses a valid status request, not its syntax`, async () => {
    const captured = capture();
    const result = await runServiceEntrypoint({
      argv: ['status'], input: canonicalJsonBytes(request), stdout: captured.stream,
      platform: 'linux', architecture,
    });
    const expected = {
      status: 'refused', operation: 'status', code: 'SERVICE_UNSUPPORTED',
      message: 'service operation is not supported by this host', writes: 0, ambiguous: false,
    };
    assert.equal(result.exitCode, EXIT_CODES.refused);
    assert.equal(captured.output(), `${canonicalJson(expected)}\n`);
  });
}

test('invalid request does not construct the lifecycle facade', async () => {
  const captured = capture();
  let constructed = false;
  const result = await runServiceEntrypoint({
    argv: ['status'], input: Buffer.from('{}'), stdout: captured.stream,
    lifecycleOptions: { get marker() { constructed = true; return undefined; } },
    platform: 'linux', architecture: 'x64',
  });
  assert.equal(result.exitCode, EXIT_CODES.usage);
  assert.equal(result.receipt.code, 'SERVICE_INVALID');
  assert.equal(constructed, false);
});

for (const [name, mode] of [
  ['invalid request', { input: 'invalid', closeFirst: true }],
  ['sealed model success', { input: 'valid', closeFirst: true }],
  ['overflow refusal', { input: 'overflow', closeFirst: true }],
  ['abort refusal', { input: 'abort', closeFirst: true }],
  ['read failure', { input: 'error', closeFirst: true }],
  ['output before borrowed close', { input: 'invalid', closeFirst: false }],
  ['failed output with sealed success', { input: 'valid', closeFirst: false, outputError: true }],
  ['foreign listeners and queued terminal errors', { input: 'invalid', closeFirst: true, foreign: true }],
]) {
  test(`source: frontend guards late borrowed input through callback/drain for ${name}`, { timeout: 10000 }, () => {
    // Owned source-only child: real streams/callbacks, not native, installed
    // service, Linux-host, or profile qualification. A model lifecycle is used
    // only for the explicitly labelled sealed-success cases.
    const script = `
      import assert from 'node:assert/strict';
      import { PassThrough, Writable } from 'node:stream';
      import { runServiceEntrypoint } from ${JSON.stringify(new URL('../src/service-entrypoint-runtime.js', import.meta.url).href)};
      const mode = ${JSON.stringify(mode)};
      const input = new PassThrough({ autoDestroy: false });
      const primary = Object.freeze(new Error('owned input failure'));
      const foreignErrors = [];
      let writes = 0, callbacks = 0, calls = 0, ownerClosing = false, destroys = 0;
      let uncaught = 0, completed = false;
      process.on('uncaughtException', (error) => {
        uncaught += 1;
        process.exitCode = error === primary ? 23 : 24;
        console.log(JSON.stringify({ uncaught, exactInputError: error === primary, writes, completed }));
      });
      const caller = {
        readable() {}, end() {},
        error(error) { foreignErrors.push(error); },
        close() { process.nextTick(() => input.emit('error', null)); },
      };
      if (mode.foreign) for (const [event, listener] of Object.entries(caller)) input.on(event, listener);
      const closed = new Promise((resolve) => input.once('close', resolve));
      const realDestroy = input.destroy;
      input.destroy = function(error) {
        assert.equal(ownerClosing, true, 'frontend must never destroy borrowed input');
        destroys += 1;
        return realDestroy.call(this, error);
      };
      const closeInput = (error) => {
        ownerClosing = true;
        try { input.destroy(error); } finally { ownerClosing = false; }
      };
      let startWrite, finishWrite;
      const started = new Promise((resolve) => { startWrite = resolve; });
      const chunks = [];
      const output = new Writable({ highWaterMark: 1, write(bytes, encoding, callback) {
        writes += 1;
        chunks.push(Buffer.from(bytes));
        finishWrite = callback;
        startWrite();
      } });
      let holdDrain = true;
      const drains = [];
      const realEmit = output.emit;
      output.emit = function(event, ...args) {
        // Delay the actual Writable's drain notification, not its write or
        // callback. This controlled source fault is not kernel delivery proof.
        if (event === 'drain' && holdDrain) { drains.push(args); return true; }
        return realEmit.call(this, event, ...args);
      };
      const realWrite = output.write;
      output.write = function(bytes, callback) {
        return realWrite.call(this, bytes, (error) => { callbacks += 1; callback(error); });
      };
      const abort = new AbortController();
      const pending = runServiceEntrypoint({
        argv: ['status'], stdin: input, stdout: output, platform: 'linux', architecture: 'x64',
        ...(mode.input === 'abort' ? { signal: abort.signal, signalName: 'SIGINT' } : {}),
        lifecycle: { status() { calls += 1; assert.equal(mode.input, 'valid'); return ${JSON.stringify(status)}; } },
      }).then((value) => { completed = true; return value; });
      if (mode.input === 'valid') input.end(Buffer.from(${JSON.stringify(canonicalJson(request))}));
      else if (mode.input === 'overflow') input.write(Buffer.alloc(${REQUEST_LIMITS.maxBytes + 1}, 32));
      else if (mode.input === 'abort') { input.write('partial'); abort.abort('SIGINT'); }
      else if (mode.input === 'error') closeInput(primary);
      else input.end('{}');
      await started;
      const guardPresent = () => {
        assert.equal(input.listenerCount('error'), mode.foreign ? 2 : 1,
          'foreign listener plus exactly one independent input guard');
      };
      guardPresent();
      assert.equal(writes, 1);
      assert.equal(callbacks, 0);
      assert.equal(completed, false);
      if (mode.closeFirst) {
        if (!input.destroyed) closeInput(primary);
        await closed;
        await new Promise(setImmediate);
        guardPresent();
        input.emit('error', 0);
      } else assert.equal(input.destroyed, false);
      finishWrite(mode.outputError ? new Error('owned output failure') : undefined);
      await new Promise(setImmediate);
      assert.equal(callbacks, 1, 'actual public write callback completed');
      if (!mode.outputError) {
        assert.equal(drains.length, 1, 'actual Writable produced required drain');
        assert.equal(completed, false, 'callback alone cannot retire output or input guard');
        guardPresent();
        input.emit('error', null);
        holdDrain = false;
        for (const args of drains) realEmit.call(output, 'drain', ...args);
      }
      const result = await pending;
      assert.equal(result.delivery, mode.outputError ? 'failed' : 'accepted');
      assert.equal(result.receipt.status, mode.input === 'valid' ? 'ok' : 'refused');
      assert.equal(result.receipt.writes, 0);
      if (mode.input !== 'valid') assert.equal(result.receipt.code,
        mode.input === 'abort' ? 'SERVICE_ABORTED' : mode.input === 'error' ? 'SERVICE_IO_FAILED' : 'SERVICE_INVALID');
      assert.equal(result.exitCode, mode.outputError ? 1 : mode.input === 'valid' ? 0 :
        mode.input === 'abort' ? 130 : mode.input === 'error' ? 1 : 64);
      assert.deepEqual(JSON.parse(Buffer.concat(chunks).toString()), result.receipt,
        'one original receipt, no late-input relabel or output-failure fallback');
      if (!mode.closeFirst) {
        assert.equal(input.closed, false, 'delivery return is not complete borrowed-source cleanup');
        guardPresent();
        input.emit('error', primary);
        assert.equal(input.destroyed, false);
        closeInput();
        await closed;
      }
      await new Promise(setImmediate);
      for (const event of ['readable', 'end', 'error', 'close']) {
        assert.deepEqual(input.listeners(event), mode.foreign ? [caller[event]] : [],
          'retire only owned handlers after actual close and output: ' + event);
      }
      assert.equal(destroys, 1, 'only the test owner closes borrowed input');
      assert.equal(calls, mode.input === 'valid' ? 1 : 0);
      assert.equal(writes, 1);
      assert.equal(uncaught, 0);
      assert.equal(primary.message, 'owned input failure');
      assert.equal(Object.isFrozen(primary), true);
      if (mode.foreign) assert.ok(foreignErrors.includes(primary) && foreignErrors.includes(null));
      output.end();
      console.log(JSON.stringify({ writes, callbacks, calls, uncaught, delivery: result.delivery, inputClosed: input.closed }));
    `;
    const child = spawnSync(process.execPath, ['--input-type=module', '--eval', script], {
      encoding: 'utf8', timeout: 8000, maxBuffer: 64 * 1024, windowsHide: true,
    });
    assert.ifError(child.error);
    assert.equal(child.status, 0, child.stderr || child.stdout);
    assert.equal(child.stderr, '');
    assert.deepEqual(JSON.parse(child.stdout.trim()), {
      writes: 1, callbacks: 1, calls: mode.input === 'valid' ? 1 : 0, uncaught: 0,
      delivery: mode.outputError ? 'failed' : 'accepted', inputClosed: true,
    });
  });
}

test('input guard witness requires observed close, output ownership and deferred exact removal', async () => {
  const input = new PassThrough({ autoDestroy: false });
  const foreign = () => {};
  for (const event of ['error', 'close']) input.on(event, foreign);
  const guard = createServiceInputGuardInternal(input);
  assert.equal(Object.isFrozen(guard), true);
  assert.equal(Object.isFrozen(guard.evidence), true);
  let retired = false;
  void guard.ownershipSettled.then(() => { retired = true; });
  const closed = new Promise((resolve) => input.once('close', resolve));
  input.destroy();
  await closed;
  await new Promise(setImmediate);
  assert.equal(retired, false, 'actual close cannot settle output ownership');
  assert.equal(guard.evidence.inputCloseObserved, true);
  assert.equal(guard.evidence.outputOwnershipSettled, false);
  input.emit('error', Object.freeze(new Error('late input error')));
  assert.equal(guard.failed, true);
  guard.settleOutput();
  assert.equal(retired, false, 'settleOutput still requires deferred listener removal');
  await guard.ownershipSettled;
  assert.deepEqual(guard.evidence, {
    inputCloseObserved: true, outputOwnershipSettled: true,
    listenersRemoved: true, retirement: 'confirmed', removalFailed: false,
  });
  for (const event of ['error', 'close']) assert.deepEqual(input.listeners(event), [foreign]);
});

test('initial input.closed is not an observed close for a newly constructed guard', async () => {
  const input = new PassThrough();
  const closed = new Promise((resolve) => input.once('close', resolve));
  input.destroy();
  await closed;
  assert.equal(input.closed, true);
  const guard = createServiceInputGuardInternal(input);
  let retired = false;
  void guard.ownershipSettled.then(() => { retired = true; });
  guard.settleOutput();
  await new Promise(setImmediate);
  assert.equal(retired, false);
  assert.equal(guard.evidence.inputCloseObserved, false);
  assert.equal(guard.evidence.retirement, 'pending');
});

test('input listener removal failure keeps a nonrejecting uncertain retirement witness', async () => {
  const input = new PassThrough({ autoDestroy: false });
  const foreign = () => {};
  for (const event of ['error', 'close']) input.on(event, foreign);
  const guard = createServiceInputGuardInternal(input);
  const realRemove = input.removeListener;
  input.removeListener = function(event, listener) {
    if (event === 'error' && listener !== foreign) throw Object.freeze(new Error('private removal failure'));
    return realRemove.call(this, event, listener);
  };
  let settled = false;
  void guard.ownershipSettled.then(() => { settled = true; }, () => { settled = true; });
  guard.settleOutput();
  const closed = new Promise((resolve) => input.once('close', resolve));
  input.destroy();
  await closed;
  await new Promise(setImmediate);
  input.emit('error', Object.freeze(new Error('still guarded')));
  assert.equal(settled, false);
  assert.equal(guard.evidence.retirement, 'uncertain');
  assert.equal(guard.evidence.removalFailed, true);
  assert.equal(guard.evidence.listenersRemoved, false);
  assert.equal(input.listenerCount('error'), 2);
  assert.deepEqual(input.listeners('close'), [foreign]);
});

test('input close-listener removal failure retains the exact terminal error guard', async (t) => {
  const input = new PassThrough({ autoDestroy: false });
  const guard = createServiceInputGuardInternal(input);
  const ownedClose = input.listeners('close')[0];
  const ownedError = input.listeners('error')[0];
  const foreign = () => {};
  input.on('close', foreign);
  const realRemove = input.removeListener;
  input.removeListener = function(event, listener) {
    if (event === 'close' && listener === ownedClose) throw Object.freeze(new Error('injected close removal failure'));
    return realRemove.call(this, event, listener);
  };
  t.after(() => { input.removeListener = realRemove; });
  let retired = false;
  void guard.ownershipSettled.then(() => { retired = true; });
  guard.settleOutput();
  const closed = new Promise((resolve) => input.once('close', resolve));
  input.destroy();
  await closed;
  await new Promise(setImmediate);
  assert.equal(input.listeners('error').includes(ownedError), true);
  assert.doesNotThrow(() => input.emit('error', Object.freeze(new Error('late input error'))));
  assert.equal(guard.failed, true);
  assert.equal(guard.evidence.retirement, 'uncertain');
  assert.equal(guard.evidence.listenersRemoved, false);
  assert.equal(retired, false);
  assert.ok(input.listeners('close').includes(foreign));
});

for (const terminal of ['error', 'close']) {
  for (const path of ['receipt', 'overflow', 'read-error']) {
    test(`frontend ${path} returns after output ${terminal} but retires only after the real callback`, async () => {
      const input = new PassThrough({ autoDestroy: false });
      const foreign = () => {};
      for (const event of ['error', 'close']) input.on(event, foreign);
      let releaseWrite, startWrite, callbacks = 0, writes = 0;
      const started = new Promise((resolve) => { startWrite = resolve; });
      const chunks = [];
      const output = new Writable({ highWaterMark: 1, write(bytes, _encoding, callback) {
        writes += 1;
        chunks.push(Buffer.from(bytes));
        releaseWrite = callback;
        startWrite();
      } });
      for (const event of ['error', 'close', 'drain']) output.on(event, foreign);
      const realWrite = output.write;
      output.write = function(bytes, callback) {
        return realWrite.call(this, bytes, (error) => { callbacks += 1; callback(error); });
      };
      const pending = runServiceEntrypoint({
        argv: ['status'], stdin: input, stdout: output, platform: 'linux', architecture: 'x64',
        lifecycle: { status() { assert.fail('invalid input must not dispatch'); } },
      });
      if (path === 'overflow') input.write(Buffer.alloc(REQUEST_LIMITS.maxBytes + 1, 32));
      else if (path === 'read-error') input.destroy(Object.freeze(new Error('input failure')));
      else input.end('{}');
      await started;
      const failure = Object.freeze(new Error('initial output failure'));
      if (terminal === 'close') {
        const closed = new Promise((resolve) => output.once('close', resolve));
        output.destroy();
        await closed;
      } else output.emit('error', failure);
      const result = await pending;
      assert.deepEqual(Object.keys(result).sort(), ['delivery', 'exitCode', 'receipt']);
      assert.equal(result.delivery, 'failed');
      assert.equal(result.exitCode, 1);
      assert.equal(result.receipt.code, path === 'read-error' ? 'SERVICE_IO_FAILED' : 'SERVICE_INVALID');
      assert.deepEqual(JSON.parse(Buffer.concat(chunks).toString()), result.receipt);
      assert.equal(callbacks, 0, 'logical failure returned while the real callback is owed');
      if (!input.closed) {
        const closed = new Promise((resolve) => input.once('close', resolve));
        input.destroy(); // The test owns the borrowed stream, not the frontend.
        await closed;
      }
      await new Promise(setImmediate);
      const inputOwned = input.listeners('error').filter((listener) => listener !== foreign);
      assert.equal(inputOwned.length, 1, 'actual input close is insufficient while output is owed');
      const outputOwned = output.listeners('error').filter((listener) => listener !== foreign);
      assert.equal(outputOwned.length, 1);
      input.emit('error', Object.freeze(new Error('late input error')));
      output.emit('error', Object.freeze(new Error('late output error')));
      releaseWrite(failure);
      assert.ok(input.listeners('error').includes(inputOwned[0]));
      assert.ok(output.listeners('error').includes(outputOwned[0]));
      await new Promise(setImmediate);
      assert.equal(callbacks, 1, 'actual public Writable callback observed separately');
      for (const event of ['error', 'close', 'drain']) assert.deepEqual(output.listeners(event), [foreign]);
      assert.ok(input.listeners('error').includes(inputOwned[0]), 'input removal is its own deferred terminal turn');
      await new Promise(setImmediate);
      for (const event of ['error', 'close']) assert.deepEqual(input.listeners(event), [foreign]);
      for (const event of ['readable', 'end']) assert.deepEqual(input.listeners(event), []);
      assert.equal(writes, 1);
      assert.equal(result.delivery, 'failed', 'physical retirement never rewrites the logical result');
    });
  }
}

test('source: supplied input bytes do not adopt or inspect borrowed stdin', async () => {
  const captured = capture();
  const result = await runServiceEntrypoint({
    argv: ['status'], input: canonicalJsonBytes(request), stdout: captured.stream,
    stdin: new Proxy({}, { get() { assert.fail('supplied bytes must not inspect stdin'); } }),
    lifecycle: { status: () => status }, platform: 'linux', architecture: 'x64',
  });
  assert.equal(result.receipt.status, 'ok');
  assert.equal(result.delivery, 'accepted');
});

for (const primary of [0, Object.freeze(new Error('registration failure'))]) {
  test(`source: partial input guard registration preserves ${typeof primary} primary and foreign handlers`, () => {
    const stream = new EventEmitter();
    const caller = () => {};
    for (const event of ['error', 'close']) stream.on(event, caller);
    const realOn = stream.on;
    stream.on = function(event, listener) {
      realOn.call(this, event, listener);
      if (event === 'close') throw primary;
      return this;
    };
    let thrown = false;
    try { createServiceInputGuardInternal(stream); } catch (error) {
      thrown = true;
      assert.equal(error, primary);
    }
    assert.equal(thrown, true);
    for (const event of ['error', 'close']) assert.deepEqual(stream.listeners(event), [caller]);
  });

  test(`source: failed input rollback still preserves exact ${typeof primary} registration throw`, () => {
    const stream = new EventEmitter();
    const foreign = () => {};
    for (const event of ['error', 'close']) stream.on(event, foreign);
    const realOn = stream.on;
    stream.on = function(event, listener) {
      realOn.call(this, event, listener);
      if (event === 'close') throw primary;
      return this;
    };
    stream.removeListener = () => { throw Object.freeze(new Error('rollback failed')); };
    let thrown = false;
    try { createServiceInputGuardInternal(stream); } catch (error) {
      thrown = true;
      assert.equal(error, primary);
    }
    assert.equal(thrown, true);
    for (const event of ['error', 'close']) assert.ok(stream.listeners(event).includes(foreign));
    stream.emit('error', Object.freeze(new Error('late error after failed construction')));
  });

  test(`source: close-only rollback failure retains the terminal guard and exact ${typeof primary} primary`, () => {
    const stream = new EventEmitter();
    const realOn = stream.on;
    const realRemove = stream.removeListener;
    stream.on = function(event, listener) {
      realOn.call(this, event, listener);
      if (event === 'close') throw primary;
      return this;
    };
    stream.removeListener = function(event, listener) {
      if (event === 'close') throw Object.freeze(new Error('close rollback failed'));
      return realRemove.call(this, event, listener);
    };
    let caught = false;
    try { createServiceInputGuardInternal(stream); } catch (error) {
      caught = true;
      assert.equal(error, primary);
    }
    assert.equal(caught, true);
    assert.equal(stream.listenerCount('error'), 1);
    assert.doesNotThrow(() => stream.emit('error', Object.freeze(new Error('late rollback error'))));
  });
}

test('invalid win32 request composes the host producer without touching native authority', async () => {
  const captured = capture();
  const result = await runServiceEntrypoint({
    argv: ['install'], input: Buffer.from('{}'), stdout: captured.stream,
    platform: 'win32', architecture: 'x64',
  });
  assert.equal(result.exitCode, EXIT_CODES.usage);
  assert.equal(result.receipt.status, 'refused');
  assert.equal(result.receipt.writes, 0);
});

test('production composition refuses before mutation when authoritative dependencies are unavailable', async () => {
  const captured = capture();
  const result = await runServiceEntrypoint({
    argv: ['install'], input: canonicalJsonBytes({
      ...request,
      source: { kind: 'github-release', tag: 'v1.0.0' },
      configuration: {
        runtimePath: '/opt/gjc/node', workingDirectory: '/var/lib/gjc', homeDirectory: '/var/lib/gjc-home',
        logDirectory: '/var/log/gjc', channelsConfig: '/etc/gjc/channels.json', expectedHostSetFingerprint: 'a'.repeat(64), expectedHostCount: 1,
      },
      expected: { serviceGeneration: 0, resourceProof: null, applicationSequenceFloor: 0 },
    }), stdout: captured.stream, lifecycleOptions: {}, platform: 'linux', architecture: 'x64',
  });
  assert.equal(result.exitCode, EXIT_CODES.usage);
  assert.equal(result.receipt.status, 'refused');
  assert.equal(result.receipt.writes, 0);
  assert.match(captured.output(), /SERVICE_INVALID/);
});

test('production mutation requires effective configuration preflight before native/store composition', async () => {
  const captured = capture();
  let nativeRead = false;
  const lifecycleOptions = new Proxy({
    roles: request.roles,
    target: request.target,
    native: {},
    observeApplication: () => {},
    compatibility: () => {},
    planResource: () => {},
    shawl: {},
  }, {
    get(target, key, receiver) {
      if (key === 'native') nativeRead = true;
      return Reflect.get(target, key, receiver);
    },
  });
  const result = await runServiceEntrypoint({
    argv: ['install'], input: canonicalJsonBytes({
      ...request,
      source: { kind: 'github-release', tag: 'v1.0.0' },
      configuration: {
        runtimePath: '/opt/gjc/node', workingDirectory: '/var/lib/gjc', homeDirectory: '/var/lib/gjc-home',
        logDirectory: '/var/log/gjc', channelsConfig: '/etc/gjc/channels.json', expectedHostSetFingerprint: 'a'.repeat(64), expectedHostCount: 1,
      },
      expected: { serviceGeneration: 0, resourceProof: null, applicationSequenceFloor: 0 },
    }), stdout: captured.stream, lifecycleOptions, platform: 'linux', architecture: 'x64',
  });
  assert.equal(result.exitCode, EXIT_CODES.usage);
  assert.equal(result.receipt.status, 'refused');
  assert.equal(result.receipt.code, 'SERVICE_INVALID');
  assert.equal(nativeRead, false);
  assert.match(captured.output(), /SERVICE_INVALID/);
});

const existingExpected = {
  serviceGeneration: 1, resourceProof: 'a'.repeat(64), currentManifestFingerprint: 'b'.repeat(64),
};
const deniedRequests = [
  ['install', {
    source: { kind: 'github-release', tag: 'v1.0.0' },
    configuration: {
      runtimePath: '/opt/gjc/node', workingDirectory: '/var/lib/gjc', homeDirectory: '/var/lib/gjc-home',
      logDirectory: '/var/log/gjc', channelsConfig: '/etc/gjc/channels.json', expectedHostSetFingerprint: 'a'.repeat(64), expectedHostCount: 1,
    },
    expected: { serviceGeneration: 0, resourceProof: null, applicationSequenceFloor: 0 },
  }],
  ['update', {
    source: { kind: 'github-release', tag: 'v1.0.0' },
    expected: { ...existingExpected, applicationSequenceFloor: 1 }, acceptServiceDisruption: true,
  }],
  ['rollback', {
    expected: { ...existingExpected, predecessorManifestFingerprint: 'c'.repeat(64) }, acceptServiceDisruption: true,
  }],
  ['uninstall', { expected: existingExpected, acceptServiceDisruption: true }],
  ...[false, true].map((acceptServiceDisruption) => ['recover', {
    expected: { transactionId: 'tx-1', journalFingerprint: 'd'.repeat(64) }, acceptServiceDisruption,
  }]),
];

for (const architecture of ['x64', 'arm64']) {
  for (const [operation, fields] of deniedRequests) {
    const label = operation === 'recover' ? `recover (disruption=${fields.acceptServiceDisruption})` : operation;
    test(`Linux ${architecture} default ${label} preserves the unsupported-host receipt`, async () => {
      const captured = capture();
      const result = await runServiceEntrypoint({
        argv: [operation], input: canonicalJsonBytes({ ...request, ...fields }),
        stdout: captured.stream, platform: 'linux', architecture,
      });
      const expected = { status: 'refused', operation, code: 'SERVICE_UNSUPPORTED',
        message: 'service operation is not supported by this host', writes: 0, ambiguous: false };
      assert.equal(result.exitCode, EXIT_CODES.refused);
      assert.equal(captured.output(), `${canonicalJson(expected)}\n`);
    });
    test(`Linux ${architecture} production ${label} refuses before any dependency inspection`, async () => {
      const captured = capture();
      const input = canonicalJsonBytes({ ...request, ...fields });
      assert.deepEqual(parseServiceRequest(input, operation, { platform: 'linux', architecture }), { ...request, ...fields });
      const authorityReads = [];
      const lifecycleOptions = new Proxy({}, {
        get(_target, key) { authorityReads.push(key); throw new Error('authority must not be inspected'); },
      });
      const result = await runServiceEntrypoint({
        argv: [operation], input, stdout: captured.stream, lifecycleOptions,
        platform: 'linux', architecture,
      });
      const expected = {
        status: 'refused', operation, code: 'SERVICE_INVALID',
        message: 'service request is invalid', writes: 0, ambiguous: false,
      };
      assert.deepEqual(result.receipt, expected);
      assert.equal(result.exitCode, EXIT_CODES.usage);
      assert.deepEqual(authorityReads, []);
      assert.equal(captured.output(), `${canonicalJson(expected)}\n`);
    });
  }

  test(`Linux ${architecture} invalid arguments refuse without inspecting dependencies`, async () => {
    const captured = capture();
    let authorityReads = 0;
    const result = await runServiceEntrypoint({
      argv: ['recover', '--unsupported'], input: canonicalJsonBytes(request), stdout: captured.stream,
      lifecycleOptions: new Proxy({}, { get() { authorityReads += 1; throw new Error('unused authority'); } }),
      platform: 'linux', architecture,
    });
    assert.equal(result.receipt.operation, 'service');
    assert.equal(result.receipt.code, 'SERVICE_INVALID');
    assert.equal(result.exitCode, EXIT_CODES.usage);
    assert.equal(authorityReads, 0);
    assert.equal(captured.output(), `${canonicalJson(result.receipt)}\n`);
  });
}

for (const [name, bytes, code, exitCode] of [
  ['valid', canonicalJsonBytes(request), 'SERVICE_UNSUPPORTED', EXIT_CODES.refused],
  ['malformed', Buffer.from('{}'), 'SERVICE_INVALID', EXIT_CODES.usage],
]) {
  test(`shipped Linux installation denial preserves ${name} streamed-input validation`, async () => {
    const captured = capture();
    const stdin = Readable.from([bytes], { objectMode: false });
    const result = await runServiceEntrypoint({ argv: ['status'], stdin, stdout: captured.stream,
      platform: 'linux', architecture: process.arch === 'arm64' ? 'arm64' : 'x64' });
    assert.equal(result.receipt.operation, 'status');
    assert.equal(result.receipt.code, code);
    assert.equal(result.receipt.writes, 0);
    assert.equal(result.receipt.ambiguous, false);
    assert.equal(result.exitCode, exitCode);
    assert.equal(result.delivery, 'accepted');
    assert.equal(captured.output(), `${canonicalJson(result.receipt)}\n`);
  });
}

// Source-only static composition tests: copy the shipped package source and
// replace its one fixed adapter with inert denial data. No test grants P0,
// supplies a fake working seed, or claims native/service acceptance.
async function deniedInstallationPackage(t) {
  const root = await mkdtemp(join(tmpdir(), 'gjc-status-installation-denial-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await cp(new URL('../src/', import.meta.url), join(root, 'src'), { recursive: true });
  await copyFile(new URL('../package.json', import.meta.url), join(root, 'package.json'));
  const dependencies = fileURLToPath(new URL('../../node_modules', import.meta.url));
  // Resolve dependencies through the same installed workspace without changing
  // any product import, package export or request/CLI launch option.
  await symlink(dependencies, join(root, 'node_modules'), process.platform === 'win32' ? 'junction' : 'dir');
  return root;
}

function installationChild(root, script) {
  const child = spawnSync(process.execPath, ['--input-type=module', '--eval', script], {
    cwd: root, encoding: 'utf8', timeout: 10000, maxBuffer: 65536,
  });
  assert.ifError(child.error);
  assert.equal(child.stderr, '', child.stderr);
  assert.equal(child.status, 0, child.stdout);
  return child;
}

test('fixed installation module is inert on import and default source selects no native authority', async () => {
  const child = spawnSync(process.execPath, ['--input-type=module', '--eval', `
    import assert from 'node:assert/strict';
    let nativeLoads = 0;
    process.dlopen = () => { nativeLoads += 1; throw new Error('native load forbidden'); };
    const module = await import(${JSON.stringify(new URL('../src/service-linux-status-installation.js', import.meta.url).href)});
    assert.deepEqual(Object.keys(module), ['linuxStatusInstallation']);
    assert.equal(module.linuxStatusInstallation, null);
    assert.equal(nativeLoads, 0);
  `], { encoding: 'utf8', timeout: 5000, maxBuffer: 65536 });
  assert.ifError(child.error);
  assert.equal(child.stderr, '');
  assert.equal(child.status, 0, child.stdout);
});

test('status adapter close uncertainty is not a clean unconfigured refusal', { skip: process.platform !== 'linux' }, async (t) => {
  const root = await deniedInstallationPackage(t);
  await writeFile(join(root, 'src/service-linux-status-installation.js'), `
    export const linuxStatusInstallation = Object.freeze({ acquire() {
      throw Object.assign(new Error('private close failure'), { cleanupUncertain: true });
    } });
  `);
  installationChild(root, `
    import assert from 'node:assert/strict';
    import { PassThrough } from 'node:stream';
    const { runServiceEntrypoint } = await import(${JSON.stringify(pathToFileURL(join(root, 'src/service-entrypoint-runtime.js')).href)});
    const stdin = new PassThrough(), stdout = new PassThrough();
    stdin.end('{}');
    const outcome = await runServiceEntrypoint({ argv: ['status'], stdin, stdout });
    assert.equal(outcome.exitCode, 1);
    const result = JSON.parse(stdout.read().toString());
    assert.equal(result.operation, 'status');
    assert.equal(result.code, 'SERVICE_IO_FAILED');
    assert.equal(result.writes, 0);
    assert.equal(result.ambiguous, true);
    assert(!JSON.stringify(result).includes('private close'));
  `);
});

test('static denial adapter is acquired only for the actual ordinary Linux streamed status route', async (t) => {
  const root = await deniedInstallationPackage(t);
  await writeFile(join(root, 'src/service-linux-status-installation.js'), `
    export const linuxStatusInstallation = Object.freeze({ acquire() {
      globalThis.statusInstallationCalls += 1;
      globalThis.statusInstallationAtRead.push(globalThis.statusInputReads);
      return null;
    } });
  `);
  installationChild(root, `
    import assert from 'node:assert/strict';
    import { PassThrough, Writable } from 'node:stream';
    import { canonicalJson, canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
    globalThis.statusInstallationCalls = 0;
    globalThis.statusInstallationAtRead = [];
    let nativeLoads = 0, optionReads = 0;
    process.dlopen = () => { nativeLoads += 1; throw new Error('native fallback forbidden'); };
    const { runServiceEntrypoint } = await import(${JSON.stringify(pathToFileURL(join(root, 'src/service-entrypoint-runtime.js')).href)});
    assert.equal(globalThis.statusInstallationCalls, 0, 'import is inert');
    const request = ${JSON.stringify(request)};
    const inputBytes = canonicalJsonBytes(request);
    const ordinary = process.platform === 'linux' && ['x64', 'arm64'].includes(process.arch);
    const base = { argv: ['status'], platform: 'linux', architecture: ['x64', 'arm64'].includes(process.arch) ? process.arch : 'x64' };
    const callerAbort = new AbortController();
    callerAbort.abort('caller cancellation');
    const osAbort = new AbortController();
    osAbort.abort('SIGTERM');
    const cases = [
      { name: 'ordinary status', acquired: Number(ordinary), code: 'SERVICE_UNSUPPORTED' },
      { name: 'malformed input', bytes: Buffer.from('{}'), acquired: Number(ordinary), code: 'SERVICE_INVALID' },
      { name: 'explicit bytes', options: { input: inputBytes }, acquired: 0, code: 'SERVICE_UNSUPPORTED' },
      { name: 'Windows tuple', options: { platform: 'win32', architecture: 'x64' }, bytes: Buffer.from('{}'), acquired: 0, code: 'SERVICE_INVALID' },
      { name: 'unsupported architecture', options: { architecture: 'ia32' }, acquired: 0, code: 'SERVICE_INVALID' },
      { name: 'different actual tuple', options: { architecture: process.arch === 'x64' ? 'arm64' : 'x64' }, acquired: 0, code: 'SERVICE_UNSUPPORTED' },
      { name: 'unknown argv', options: { argv: ['unknown'] }, acquired: 0, code: 'SERVICE_INVALID' },
      { name: 'multiple argv', options: { argv: ['status', '--unsupported'] }, acquired: 0, code: 'SERVICE_INVALID' },
      { name: 'empty argv', options: { argv: [] }, acquired: 0, code: 'SERVICE_INVALID' },
      { name: 'explicit lifecycle null', options: { lifecycle: null }, acquired: 0, code: 'SERVICE_INVALID' },
      { name: 'explicit options null', options: { lifecycleOptions: null }, acquired: 0, code: 'SERVICE_INVALID' },
      { name: 'explicit options object', options: { lifecycleOptions: {} }, bytes: Buffer.from('{}'), acquired: 0, code: 'SERVICE_INVALID' },
      { name: 'injected lifecycle', options: { lifecycle: { status() {
        throw Object.assign(new Error('bounded injected refusal'), { code: 'SERVICE_ACCESS_DENIED', writes: 0, ambiguous: false });
      } } }, acquired: 0, code: 'SERVICE_ACCESS_DENIED' },
      { name: 'TTY', tty: true, acquired: 0, code: 'SERVICE_INVALID' },
      { name: 'already caller-aborted', options: { signal: callerAbort.signal }, acquired: 0, code: 'SERVICE_ABORTED', exitCode: 1 },
      { name: 'already OS-terminated', options: { processSignal: osAbort.signal }, acquired: 0, code: 'SERVICE_ABORTED', exitCode: 143 },
      ...${JSON.stringify(deniedRequests)}.map(([operation, fields]) => ({ name: operation,
        options: { argv: [operation] }, bytes: canonicalJsonBytes({ ...request, ...fields }), acquired: 0, code: 'SERVICE_UNSUPPORTED' })),
    ];
    for (const item of cases) {
      globalThis.statusInstallationCalls = 0;
      globalThis.statusInstallationAtRead = [];
      globalThis.statusInputReads = 0;
      const input = new PassThrough({ autoDestroy: false });
      input.isTTY = item.tty === true;
      const read = input.read;
      input.read = function(...args) { globalThis.statusInputReads += 1; return read.apply(this, args); };
      input.end(item.bytes ?? inputBytes);
      globalThis.statusInputReads = 0;
      const chunks = [];
      const stdout = new Writable({ write(bytes, _encoding, callback) { chunks.push(Buffer.from(bytes)); callback(); } });
      const options = { ...base, ...item.options, stdin: input, stdout };
      if (Object.hasOwn(item.options ?? {}, 'input')) {
        options.stdin = new Proxy({}, { get() { assert.fail('explicit bytes must not inspect stdin'); } });
      }
      Object.defineProperty(options, 'qualifier', { get() { optionReads += 1; throw new Error('no public qualifier'); } });
      const result = await runServiceEntrypoint(options);
      assert.equal(globalThis.statusInstallationCalls, item.acquired, item.name);
      assert.deepEqual(globalThis.statusInstallationAtRead, item.acquired ? [0] : [], item.name);
      assert.equal(result.receipt.code, item.code, item.name);
      assert.equal(result.receipt.writes, 0, item.name);
      if (item.exitCode !== undefined) assert.equal(result.exitCode, item.exitCode, item.name);
      assert.equal(Buffer.concat(chunks).toString(), canonicalJson(result.receipt) + '\\n', item.name);
      input.destroy();
    }
    assert.equal(nativeLoads, 0);
    assert.equal(optionReads, 0);
  `);
});

test('adapter null, exceptions and malformed authority preserve input validation without native fallback', async (t) => {
  const root = await deniedInstallationPackage(t);
  const binding = { generation: 'a'.repeat(64), inventoryWrapperSha256: 'b'.repeat(64), roles, managementGid: 1000,
    privatePolicy: { byteLength: 1, sha256: 'c'.repeat(64) }, canonicalPolicy: { byteLength: 1, sha256: 'd'.repeat(64) } };
  const modes = [
    ['mutable installation', null, '({acquire(){globalThis.acquisitions += 1; return null;}})', 0],
    ['async acquisition', null, 'Object.freeze({async acquire(){globalThis.acquisitions += 1; return null;}})', 0],
    ['acquire accessor', null, "Object.freeze({get acquire(){globalThis.accessors += 1; throw new Error('acquire getter');}})", 0],
    ['extra installation field', null, 'Object.freeze({acquire(){globalThis.acquisitions += 1; return null;}, path:"/not-authority"})', 0],
    ['null', 'null'],
    ['throw', "throw new Error('private installation path /never/publish')"],
    ['promise', 'Promise.resolve(null)'],
    ['missing record', '{}'],
    ['binding accessor', "Object.defineProperty({seed:{}}, 'binding', {get(){ globalThis.accessors += 1; throw new Error('binding getter'); }})"],
    ['seed accessor', "Object.defineProperty({binding}, 'seed', {get(){ globalThis.accessors += 1; throw new Error('seed getter'); }})"],
    ['invalid binding', "({binding:{generation:'invalid'}, seed:{monotonicNs(){ globalThis.nativeCalls += 1; throw new Error('not a seed'); }}})"],
    ['binding proxy', "({binding:new Proxy(binding,{getPrototypeOf(){globalThis.accessors += 1; throw new Error('proxy');}}), seed:{}})"],
    ['missing seed clock', '({binding, seed:{}})'],
    ['seed clock accessor', "({binding, seed:Object.defineProperty({},'monotonicNs',{get(){globalThis.accessors += 1; throw new Error('clock getter');}})})"],
    ['async seed clock', '({binding, seed:{async monotonicNs(){globalThis.nativeCalls += 1;}}})'],
  ];
  for (const [name, expression, installation, calls = 2] of modes) {
    const source = installation ?? `Object.freeze({ acquire() {
      globalThis.acquisitions += 1;
      ${name === 'throw' ? `${expression};` : `return ${expression};`}
    } })`;
    await writeFile(join(root, 'src/service-linux-status-installation.js'), `
      const binding = ${JSON.stringify(binding)};
      export const linuxStatusInstallation = ${source};
    `);
    installationChild(root, `
      import assert from 'node:assert/strict';
      import { Readable, Writable } from 'node:stream';
      import { canonicalJson, canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
      globalThis.acquisitions = 0; globalThis.accessors = 0; globalThis.nativeCalls = 0;
      process.dlopen = () => { globalThis.nativeCalls += 1; throw new Error('no native fallback'); };
      const { runServiceEntrypoint } = await import(${JSON.stringify(pathToFileURL(join(root, 'src/service-entrypoint-runtime.js')).href)});
      for (const [input, code, exitCode] of [[{}, 'SERVICE_INVALID', 64], [${JSON.stringify(request)}, 'SERVICE_UNSUPPORTED', 1]]) {
        const chunks = [];
        const output = new Writable({ write(bytes, _encoding, callback) { chunks.push(Buffer.from(bytes)); callback(); } });
        const result = await runServiceEntrypoint({ argv:['status'], stdin:Readable.from([canonicalJsonBytes(input)], {objectMode:false}),
          stdout:output, platform:'linux', architecture:['x64','arm64'].includes(process.arch) ? process.arch : 'x64' });
        assert.equal(result.receipt.code, code, ${JSON.stringify(name)});
        assert.equal(result.exitCode, exitCode);
        assert.equal(result.receipt.ambiguous, false);
        assert.equal(Buffer.concat(chunks).toString(), canonicalJson(result.receipt) + '\\n');
        assert.equal(Buffer.concat(chunks).includes(Buffer.from('/never/publish')), false);
      }
      const eligible = process.platform === 'linux' && ['x64','arm64'].includes(process.arch);
      assert.equal(globalThis.acquisitions, eligible ? ${calls} : 0);
      assert.equal(globalThis.accessors, 0);
      assert.equal(globalThis.nativeCalls, 0);
    `);
  }
});

const firstInstallRequest = {
  schemaVersion: 1, target: FIRST_INSTALL_TARGET, roles,
  source: { kind: 'offline', applicationManifestPath: `${GENERATION_ROOT}/release/gjc-remote-service-linux-x64.manifest.json`,
    applicationSignaturePath: `${GENERATION_ROOT}/gjc-remote-service-linux-x64.manifest.json.sig`,
    applicationArchivePath: `${GENERATION_ROOT}/release/gjc-remote-service-0.4.0-rc.15-linux-x64.tar.gz` },
  configuration: { runtimePath: `${CONTROLLER_ROOT}/runtime/bin/bun`, workingDirectory: '/var/lib/gjc-first-install/work',
    homeDirectory: '/var/lib/gjc-first-install/home', logDirectory: '/var/log/gjc-first-install' },
  expected: { serviceGeneration: 0, resourceProof: null, applicationSequenceFloor: 0 },
};
const firstInstallBinding = { schemaVersion: 1, guest: 'gjc-issue240-first-install', generation: 'a'.repeat(64),
  manifestFingerprint: FIRST_INSTALL_MANIFEST, environmentSha256: 'b'.repeat(64), runtimeSha256: 'c'.repeat(64),
  scopeFingerprint: 'd'.repeat(64), roles, managementGid: 1000, peerUid: 1999, peerUrl: 'ws://127.0.0.1:13791' };
const firstInstallBindingSource = `
  import { snapshotLinuxFirstInstallAdapterBindingInternal } from './service-linux-first-install-adapter.js';
  const binding = snapshotLinuxFirstInstallAdapterBindingInternal(${JSON.stringify(firstInstallBinding)});
`;

test('first-install static composition is independently inert and unavailable in the shipped package', async () => {
  const child = spawnSync(process.execPath, ['--input-type=module', '--eval', `
    import assert from 'node:assert/strict';
    let nativeLoads = 0;
    process.dlopen = () => { nativeLoads += 1; throw new Error('no native authority on import'); };
    const first = await import(${JSON.stringify(new URL('../src/service-linux-first-installation.js', import.meta.url).href)});
    const status = await import(${JSON.stringify(new URL('../src/service-linux-status-installation.js', import.meta.url).href)});
    assert.deepEqual(Object.keys(first), ['linuxFirstInstallation']);
    assert.equal(first.linuxFirstInstallation, null);
    assert.equal(status.linuxStatusInstallation, null);
    assert.equal(nativeLoads, 0);
  `], { encoding: 'utf8', timeout: 5000, maxBuffer: 65536 });
  assert.ifError(child.error);
  assert.equal(child.stderr, '');
  assert.equal(child.status, 0, child.stdout);
});

for (const [name, bytes, code, exitCode] of [
  ['canonical', canonicalJsonBytes(firstInstallRequest), 'SERVICE_UNSUPPORTED', EXIT_CODES.refused],
  ['malformed', Buffer.from('{}'), 'SERVICE_INVALID', EXIT_CODES.usage],
  ['noncanonical', Buffer.concat([canonicalJsonBytes(firstInstallRequest), Buffer.from('\n')]), 'SERVICE_INVALID', EXIT_CODES.usage],
]) {
  test(`default first-install ${name} streamed request retains bounded zero-write refusal`, async () => {
    const captured = capture();
    const result = await runServiceEntrypoint({ argv: ['install'],
      stdin: Readable.from([bytes], { objectMode: false }), stdout: captured.stream,
      platform: 'linux', architecture: 'x64' });
    assert.equal(result.receipt.operation, 'install');
    assert.equal(result.receipt.code, code);
    assert.equal(result.receipt.writes, 0);
    assert.equal(result.receipt.ambiguous, false);
    assert.equal(result.exitCode, exitCode);
    assert.equal(result.delivery, 'accepted');
    assert.equal(captured.output(), `${canonicalJson(result.receipt)}\n`);
  });
}

test('first-install acquisition follows canonical validation, root identity, offline daemon and zero CAS fences only', async (t) => {
  const root = await deniedInstallationPackage(t);
  await writeFile(join(root, 'src/service-linux-first-installation.js'), `
    ${firstInstallBindingSource}
    export const linuxFirstInstallation = () => Object.freeze({ binding, acquire() {
      globalThis.firstInstallAcquisitions += 1;
      globalThis.firstInstallArgumentCounts.push(arguments.length);
      globalThis.firstInstallEof.push(globalThis.firstInstallInput.readableEnded);
      return null;
    } });
  `);
  installationChild(root, `
    import assert from 'node:assert/strict';
    import { PassThrough, Writable } from 'node:stream';
    import { canonicalJson, canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
    // Modeled UID values test branch ordering only. The adapter always denies;
    // neither native authority nor actual root/guest admission is established.
    let uid = 0, euid = 0, nativeCalls = 0, optionReads = 0, injectedCalls = 0;
    process.getuid = () => uid;
    process.geteuid = () => euid;
    process.dlopen = () => { nativeCalls += 1; throw new Error('native fallback forbidden'); };
    globalThis.firstInstallAcquisitions = 0;
    globalThis.firstInstallArgumentCounts = [];
    globalThis.firstInstallEof = [];
    const { runServiceEntrypoint } = await import(${JSON.stringify(pathToFileURL(join(root, 'src/service-entrypoint-runtime.js')).href)});
    assert.equal(globalThis.firstInstallAcquisitions, 0, 'import is inert');
    const first = ${JSON.stringify(firstInstallRequest)};
    const status = ${JSON.stringify(request)};
    const base = { argv: ['install'], platform: 'linux', architecture: 'x64' };
    const rootRoute = process.platform === 'linux' && process.arch === 'x64';
    const aborted = new AbortController();
    aborted.abort();
    const cases = [
      { name: 'first install', acquisitions: Number(rootRoute), code: 'SERVICE_UNSUPPORTED' },
      { name: 'real nonroot', uid: 1000, euid: 1000, code: 'SERVICE_UNSUPPORTED' },
      { name: 'real UID mismatch', uid: 1000, code: 'SERVICE_UNSUPPORTED' },
      { name: 'effective UID mismatch', euid: 1000, code: 'SERVICE_UNSUPPORTED' },
      { name: 'malformed schema', value: {}, code: 'SERVICE_INVALID' },
      { name: 'noncanonical bytes', bytes: Buffer.concat([canonicalJsonBytes(first), Buffer.from('\\n')]), code: 'SERVICE_INVALID' },
      { name: 'nonzero generation', value: { ...first, expected: { ...first.expected, serviceGeneration: 1 } }, code: 'SERVICE_INVALID' },
      { name: 'existing resource', value: { ...first, expected: { ...first.expected, resourceProof: 'a'.repeat(64) } }, code: 'SERVICE_INVALID' },
      { name: 'nonzero floor', value: { ...first, expected: { ...first.expected, applicationSequenceFloor: 1 } }, code: 'SERVICE_UNSUPPORTED' },
      { name: 'online source', value: { ...first, source: { kind: 'github-release', tag: 'v1.0.0' } }, code: 'SERVICE_UNSUPPORTED' },
      { name: 'different daemon target', value: { ...first, target: { ...first.target, hostId: 'other-valid-daemon' } }, code: 'SERVICE_UNSUPPORTED' },
      ...['applicationManifestPath', 'applicationSignaturePath', 'applicationArchivePath'].map((field) => ({
        name: 'different exact offline ' + field, value: { ...first, source: { ...first.source, [field]: first.source[field] + '.other' } }, code: 'SERVICE_UNSUPPORTED' })),
      ...['runtimePath', 'workingDirectory', 'homeDirectory', 'logDirectory'].map((field) => ({
        name: 'different exact configuration ' + field,
        value: { ...first, configuration: { ...first.configuration, [field]: first.configuration[field] + '-other' } }, code: 'SERVICE_UNSUPPORTED' })),
      ...['management', 'bot', 'recovery', 'daemon'].map((role) => ({ name: 'different exact role ' + role,
        value: { ...first, roles: { ...first.roles, [role]: { kind: 'uid', value: 'uid:54321' } } }, code: 'SERVICE_UNSUPPORTED' })),
      { name: 'bot target', value: { ...first, target: { component: 'bot' }, configuration: { ...first.configuration,
        channelsConfig: '/fixture/channels.json', expectedHostSetFingerprint: 'a'.repeat(64), expectedHostCount: 1 } }, code: 'SERVICE_UNSUPPORTED' },
      { name: 'explicit bytes', options: { input: canonicalJsonBytes(first) }, code: 'SERVICE_UNSUPPORTED' },
      { name: 'explicit options', options: { lifecycleOptions: {} }, code: 'SERVICE_INVALID' },
      { name: 'explicit null options', options: { lifecycleOptions: null }, code: 'SERVICE_INVALID' },
      { name: 'explicit null lifecycle', options: { lifecycle: null }, code: 'SERVICE_INVALID' },
      { name: 'injected install', options: { lifecycle: { install() {
        injectedCalls += 1;
        throw Object.assign(new Error('injected refusal only'), { code: 'SERVICE_ACCESS_DENIED', writes: 0, ambiguous: false });
      } } }, code: 'SERVICE_ACCESS_DENIED' },
      { name: 'Windows tuple', options: { platform: 'win32' }, value: {}, code: 'SERVICE_INVALID' },
      { name: 'arm64 tuple', options: { architecture: 'arm64' }, code: 'SERVICE_UNSUPPORTED' },
      { name: 'invalid tuple', options: { architecture: 'ia32' }, code: 'SERVICE_INVALID' },
      { name: 'multiple argv', options: { argv: ['install', '--unsupported'] }, code: 'SERVICE_INVALID' },
      { name: 'unknown argv', options: { argv: ['unknown'] }, code: 'SERVICE_INVALID' },
      { name: 'status stays independent', options: { argv: ['status'] }, value: status, code: 'SERVICE_UNSUPPORTED' },
      { name: 'TTY', tty: true, code: 'SERVICE_INVALID' },
      { name: 'canceled', options: { signal: aborted.signal }, code: 'SERVICE_ABORTED' },
      ...${JSON.stringify(deniedRequests.filter(([operation]) => operation !== 'install'))}.map(([operation, fields]) => ({
        name: operation, options: { argv: [operation] }, value: { ...status, ...fields }, code: 'SERVICE_UNSUPPORTED' })),
    ];
    for (const item of cases) {
      uid = item.uid ?? 0;
      euid = item.euid ?? 0;
      globalThis.firstInstallAcquisitions = 0;
      globalThis.firstInstallArgumentCounts = [];
      globalThis.firstInstallEof = [];
      const stdin = new PassThrough({ autoDestroy: false });
      stdin.isTTY = item.tty === true;
      stdin.end(item.bytes ?? canonicalJsonBytes(item.value ?? first));
      globalThis.firstInstallInput = stdin;
      const chunks = [];
      const stdout = new Writable({ write(bytes, _encoding, callback) { chunks.push(Buffer.from(bytes)); callback(); } });
      const options = { ...base, ...item.options, stdin, stdout };
      if (item.options?.input !== undefined) options.stdin = new Proxy({}, { get() { assert.fail('supplied bytes must not inspect stdin'); } });
      Object.defineProperty(options, 'firstInstallation', { get() { optionReads += 1; throw new Error('no public install authority'); } });
      const result = await runServiceEntrypoint(options);
      const expectedAcquisitions = item.acquisitions ?? 0;
      assert.equal(globalThis.firstInstallAcquisitions, expectedAcquisitions, item.name);
      assert.deepEqual(globalThis.firstInstallArgumentCounts, expectedAcquisitions ? [0] : [], item.name);
      assert.deepEqual(globalThis.firstInstallEof, expectedAcquisitions ? [true] : [], item.name);
      assert.equal(result.receipt.code, item.code, item.name);
      assert.equal(result.receipt.writes, 0, item.name);
      assert.equal(result.receipt.ambiguous, false, item.name);
      assert.equal(result.exitCode, item.code === 'SERVICE_INVALID' ? 64 : 1, item.name);
      assert.equal(Buffer.concat(chunks).toString(), canonicalJson(result.receipt) + '\\n', item.name);
      stdin.destroy();
    }
    assert.equal(injectedCalls, 1, 'the existing injected install is invoked only once');
    assert.equal(nativeCalls, 0);
    assert.equal(optionReads, 0);
  `);
});

test('first-install static adapter denial and shape failures cannot acquire native authority', async (t) => {
  const root = await deniedInstallationPackage(t);
  const modes = [
    ['null adapter', 'null', 0],
    ['unconfirmed record close', "(() => {throw new Error('private record /never/publish')})()", 0],
    ['obsolete private shape', 'Object.freeze({acquire(){globalThis.firstAcquisitions += 1; return null;}})', 0],
    ['mutable adapter', '({binding,acquire(){globalThis.firstAcquisitions += 1; return null;}})', 0],
    ['mutable binding', 'Object.freeze({binding:{...binding},acquire(){globalThis.firstAcquisitions += 1; return null;}})', 0],
    ['binding accessor', "Object.freeze({get binding(){globalThis.firstAccessors += 1; throw new Error('private binding getter');},acquire(){globalThis.firstAcquisitions += 1; return null;}})", 0],
    ['async acquire', 'Object.freeze({binding,async acquire(){globalThis.firstAcquisitions += 1; return null;}})', 0],
    ['acquire accessor', "Object.freeze({binding,get acquire(){globalThis.firstAccessors += 1; throw new Error('private getter');}})", 0],
    ['extra selector', 'Object.freeze({binding,acquire(){globalThis.firstAcquisitions += 1; return null;},path:"/not-authority"})', 0],
    ['null authority', 'Object.freeze({binding,acquire(){globalThis.firstAcquisitions += 1; return null;}})', 1],
    ['throwing acquire', "Object.freeze({binding,acquire(){globalThis.firstAcquisitions += 1; throw new Error('private install /never/publish');}})", 1],
    ['unconfirmed image close', "Object.freeze({binding,acquire(){globalThis.firstAcquisitions += 1; throw Object.assign(new Error('private /never/publish'),{code:'SERVICE_IO_FAILED',writes:0,ambiguous:true});}})", 1],
    ['async authority', 'Object.freeze({binding,acquire(){globalThis.firstAcquisitions += 1; return Promise.resolve(null);}})', 1],
    ['scalar authority', 'Object.freeze({binding,acquire(){globalThis.firstAcquisitions += 1; return 1;}})', 1],
  ];
  for (const [name, adapter, calls] of modes) {
    await writeFile(join(root, 'src/service-linux-first-installation.js'), `${firstInstallBindingSource}\nexport const linuxFirstInstallation = () => (${adapter});\n`);
    installationChild(root, `
      import assert from 'node:assert/strict';
      import { Readable, Writable } from 'node:stream';
      import { canonicalJson, canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
      // Model only the UID branch. Every adapter denies; no host is constructed.
      process.getuid = () => 0;
      process.geteuid = () => 0;
      globalThis.firstAcquisitions = 0; globalThis.firstAccessors = 0; globalThis.nativeLoads = 0;
      process.dlopen = () => { globalThis.nativeLoads += 1; throw new Error('native fallback forbidden'); };
      const { runServiceEntrypoint } = await import(${JSON.stringify(pathToFileURL(join(root, 'src/service-entrypoint-runtime.js')).href)});
      const invokedFailure = process.platform === 'linux' && process.arch === 'x64' && ${['unconfirmed record close', 'throwing acquire', 'unconfirmed image close'].includes(name)};
      for (const [request, code, exitCode] of [[{}, 'SERVICE_INVALID', 64], [${JSON.stringify(firstInstallRequest)}, invokedFailure ? 'SERVICE_IO_FAILED' : 'SERVICE_UNSUPPORTED', 1]]) {
        const chunks = [];
        const stdout = new Writable({ write(bytes, _encoding, callback) { chunks.push(Buffer.from(bytes)); callback(); } });
        const result = await runServiceEntrypoint({ argv: ['install'], stdin: Readable.from([canonicalJsonBytes(request)], { objectMode: false }),
          stdout, platform: 'linux', architecture: 'x64' });
        assert.equal(result.receipt.code, code, ${JSON.stringify(name)});
        assert.equal(result.exitCode, exitCode);
        assert.equal(result.receipt.writes, 0);
        assert.equal(result.receipt.ambiguous, code === 'SERVICE_IO_FAILED');
        assert.equal(Buffer.concat(chunks).toString(), canonicalJson(result.receipt) + '\\n');
        assert.equal(Buffer.concat(chunks).includes(Buffer.from('/never/publish')), false);
      }
      const rootRoute = process.platform === 'linux' && process.arch === 'x64';
      assert.equal(globalThis.firstAcquisitions, rootRoute ? ${calls} : 0);
      assert.equal(globalThis.firstAccessors, 0);
      assert.equal(globalThis.nativeLoads, 0);
    `);
  }
});

// Successor slot checks call the internal function with an injected slot. The
// last test below also runs the lifecycleFactory branch end to end in a child
// process with a modeled UID 0. No real root, systemd or /opt is involved.
const successorRequest = {
  ...request, target: { component: 'daemon' },
  expected: { serviceGeneration: 1, resourceProof: 'a'.repeat(64), currentManifestFingerprint: 'b'.repeat(64) },
  acceptServiceDisruption: true,
};
const successorSha = (value) => createHash('sha256').update(canonicalJsonBytes(value, REQUEST_LIMITS)).digest('hex');
const successorBinding = (overrides = {}) => Object.freeze({
  operation: 'uninstall', requestSha256: successorSha(successorRequest), ...overrides,
});
const successorFacade = () => Object.freeze({ uninstall() {} });
function successorSlot({ binding = successorBinding(), facade = successorFacade } = {}) {
  const calls = [];
  const acquire = function () { calls.push(arguments.length); return facade(); };
  const adapter = Object.freeze({ binding, acquire });
  return { slot: () => adapter, calls };
}
const runSuccessor = (slot, operation = 'uninstall', value = successorRequest) =>
  acquireLinuxSuccessorInstallationInternal(slot, operation, value);
const withAccessor = (target, key, value) => Object.defineProperty(target, key, { enumerable: true, get: () => value });

test('the shipped successor slot is an inert null', () => {
  assert.equal(linuxSuccessorInstallation, null);
  assert.equal(runSuccessor(linuxSuccessorInstallation), null);
});

test('a matching successor slot calls acquire exactly once with no arguments and returns its facade', () => {
  const facade = successorFacade();
  const { slot, calls } = successorSlot({ facade: () => facade });
  assert.equal(runSuccessor(slot), facade);
  assert.deepEqual(calls, [0]);
});

test('every successor operation is accepted with its own method name; other operations are not', () => {
  for (const operation of ['update', 'rollback', 'uninstall', 'recover']) {
    const facade = Object.freeze({ [operation]() {} });
    const { slot, calls } = successorSlot({ binding: successorBinding({ operation }), facade: () => facade });
    assert.equal(runSuccessor(slot, operation), facade, operation);
    assert.deepEqual(calls, [0]);
  }
  for (const operation of ['install', 'status', 'bogus']) {
    const { slot, calls } = successorSlot({ binding: successorBinding({ operation }) });
    assert.equal(runSuccessor(slot, operation), null, operation);
    assert.deepEqual(calls, []);
  }
});

test('a successor slot bound to another operation or a different request is a null slot', () => {
  const cases = [
    ['bound operation', successorSlot({ binding: successorBinding({ operation: 'rollback' }) }), 'uninstall', successorRequest],
    ['request field', successorSlot(), 'uninstall', { ...successorRequest, acceptServiceDisruption: false }],
    ['nested request field', successorSlot(), 'uninstall',
      { ...successorRequest, expected: { ...successorRequest.expected, serviceGeneration: 2 } }],
    ['cli operation', successorSlot(), 'rollback', successorRequest],
    ['unhashable request', successorSlot(), 'uninstall', { ...successorRequest, bad: undefined }],
  ];
  for (const [name, { slot, calls }, operation, value] of cases) {
    assert.equal(runSuccessor(slot, operation, value), null, name);
    assert.deepEqual(calls, [], name);
  }
});

test('malformed successor slot shapes are a null slot and never call acquire', () => {
  const calls = [];
  const acquire = () => { calls.push('x'); return successorFacade(); };
  const binding = successorBinding();
  const hash = binding.requestSha256;
  const shapes = {
    'non-function slot': Object.freeze({ binding, acquire }),
    'async slot': async () => Object.freeze({ binding, acquire }),
    'generator slot': function* (probe = calls.push('slot')) { yield Object.freeze({ binding, acquire }); },
    'proxy slot': new Proxy(() => Object.freeze({ binding, acquire }), {}),
    'non-frozen adapter': () => ({ binding, acquire }),
    'missing acquire': () => Object.freeze({ binding }),
    'missing binding': () => Object.freeze({ acquire }),
    'extra property': () => Object.freeze({ binding, acquire, extra: 1 }),
    'accessor binding': () => Object.freeze(withAccessor({ acquire }, 'binding', binding)),
    'accessor acquire': () => Object.freeze(withAccessor({ binding }, 'acquire', acquire)),
    'non-enumerable acquire': () => Object.freeze(Object.defineProperty({ binding }, 'acquire', { value: acquire })),
    'symbol property': () => Object.freeze({ binding, [Symbol('x')]: acquire }),
    'null adapter': () => null,
    'array adapter': () => Object.freeze([binding, acquire]),
    'prototype adapter': () => Object.freeze(Object.assign(Object.create({}), { binding, acquire })),
    'proxy adapter': () => new Proxy(Object.freeze({ binding, acquire }), {}),
    'async acquire': () => Object.freeze({ binding, acquire: async () => { calls.push('x'); } }),
    'generator acquire': () => Object.freeze({ binding, acquire: function* (probe = calls.push('x')) {} }),
    'proxy acquire': () => Object.freeze({ binding, acquire: new Proxy(acquire, {}) }),
    'non-function acquire': () => Object.freeze({ binding, acquire: 1 }),
    'non-frozen binding': () => Object.freeze({ binding: { ...binding }, acquire }),
    'extra binding key': () => Object.freeze({ binding: Object.freeze({ ...binding, extra: 1 }), acquire }),
    'missing binding key': () => Object.freeze({ binding: Object.freeze({ operation: 'uninstall' }), acquire }),
    'renamed binding key': () => Object.freeze({ binding: Object.freeze({ operation: 'uninstall', requestSha: hash }), acquire }),
    'accessor binding key': () => Object.freeze({
      binding: Object.freeze(withAccessor({ operation: 'uninstall' }, 'requestSha256', hash)), acquire }),
    'proxy binding': () => Object.freeze({ binding: new Proxy(binding, {}), acquire }),
    'uppercase hash': () => Object.freeze({ binding: successorBinding({ requestSha256: hash.toUpperCase() }), acquire }),
    'short hash': () => Object.freeze({ binding: successorBinding({ requestSha256: hash.slice(1) }), acquire }),
    'long hash': () => Object.freeze({ binding: successorBinding({ requestSha256: `${hash}0` }), acquire }),
    'non-string hash': () => Object.freeze({ binding: successorBinding({ requestSha256: 1 }), acquire }),
    'unknown operation': () => Object.freeze({ binding: successorBinding({ operation: 'install' }), acquire }),
  };
  for (const [name, shape] of Object.entries(shapes)) assert.equal(runSuccessor(shape), null, name);
  assert.deepEqual(calls, []);
});

test('a null successor facade is a clean denial; any other malformed return after acquire is ambiguous', () => {
  const empty = successorSlot({ facade: () => null });
  assert.equal(runSuccessor(empty.slot), null);
  assert.deepEqual(empty.calls, [0]);
  const method = () => {};
  // acquire has run and may have consumed a one-shot authority: none of these
  // may be reported as the clean, unconfigured refusal.
  const facades = {
    undefined: undefined,
    promise: Promise.resolve(Object.freeze({ uninstall: method })),
    function: method,
    array: Object.freeze([method]),
    empty: Object.freeze({}),
    'wrong method name': Object.freeze({ update: method }),
    'extra property': Object.freeze({ uninstall: method, other: method }),
    'non-function method': Object.freeze({ uninstall: 1 }),
    accessor: Object.freeze(withAccessor({}, 'uninstall', method)),
    'non-enumerable': Object.freeze(Object.defineProperty({}, 'uninstall', { value: method })),
    'proxy facade': new Proxy(Object.freeze({ uninstall: method }), {}),
    'proxy method': Object.freeze({ uninstall: new Proxy(method, {}) }),
    'null prototype': Object.freeze(Object.assign(Object.create(null), { uninstall: method })),
    'symbol key': Object.freeze({ [Symbol('uninstall')]: method }),
    'not frozen': { uninstall: method },
  };
  for (const [name, facade] of Object.entries(facades)) {
    const { slot, calls } = successorSlot({ facade: () => facade });
    assert.throws(() => runSuccessor(slot), (error) => error.code === 'SERVICE_IO_FAILED' && error.writes === 0 &&
      error.ambiguous === true, name);
    assert.deepEqual(calls, [0], name);
  }
});

test('successor acquire is called on the adapter itself', () => {
  let receiver;
  const facade = successorFacade();
  const adapter = Object.freeze({ binding: successorBinding(), acquire() { receiver = this; return facade; } });
  assert.equal(runSuccessor(() => adapter), facade);
  assert.equal(receiver, adapter);
});

test('a throwing successor slot is an ambiguous unwritten SERVICE_IO_FAILED', () => {
  assert.throws(() => runSuccessor(() => {
    throw Object.assign(new Error('private /path'), { code: 'SERVICE_STALE', writes: 5, ambiguous: false });
  }), (error) => error.code === 'SERVICE_IO_FAILED' && error.writes === 0 && error.ambiguous === true &&
    !error.message.includes('/path'));
});

test('a throwing successor acquire keeps recognised codes and known writes', () => {
  const run = (cause) => {
    const slot = () => Object.freeze({ binding: successorBinding(), acquire() { throw cause; } });
    try { runSuccessor(slot); } catch (error) { return error; }
    return assert.fail('expected a throw');
  };
  const shape = (error) => [error.code, error.writes, error.ambiguous];
  for (const code of ['SERVICE_UNSUPPORTED', 'SERVICE_ACCESS_DENIED', 'SERVICE_IO_FAILED', 'SERVICE_STALE', 'SERVICE_MANUAL_CLEANUP']) {
    assert.deepEqual(shape(run(Object.assign(new Error('x'), { code, writes: 3, ambiguous: false }))), [code, 3, false]);
  }
  assert.deepEqual(shape(run(Object.assign(new Error('x'), { code: 'SERVICE_INVALID', writes: 2, ambiguous: false }))),
    ['SERVICE_IO_FAILED', 2, false]);
  assert.deepEqual(shape(run(Object.assign(new Error('x'), { code: 'SERVICE_STALE', writes: 0, ambiguous: false }))),
    ['SERVICE_STALE', 0, false]);
  for (const writes of [undefined, -1, 1.5, '3', Number.MAX_SAFE_INTEGER + 1, NaN]) {
    assert.deepEqual(shape(run(Object.assign(new Error('x'), { code: 'SERVICE_STALE', writes, ambiguous: false }))),
      ['SERVICE_STALE', 0, true], String(writes));
  }
  for (const ambiguous of [true, undefined, 'false', 0]) {
    assert.deepEqual(shape(run(Object.assign(new Error('x'), { code: 'SERVICE_STALE', writes: 4, ambiguous }))),
      ['SERVICE_STALE', 4, true], String(ambiguous));
  }
  for (const cause of [null, 'text', new Proxy(Object.assign(new Error('x'), { writes: 9, ambiguous: false }), {})]) {
    assert.deepEqual(shape(run(cause)), ['SERVICE_IO_FAILED', 0, true]);
  }
  assert.deepEqual(shape(run(Object.defineProperty(new Error('x'), 'writes', { get() { throw new Error('read'); } }))),
    ['SERVICE_IO_FAILED', 0, true]);
});

test('bot acquisition follows operation, request binding, root identity, bot target and the existing injection fences only', async (t) => {
  const root = await deniedInstallationPackage(t);
  // Modeled UIDs test the branch order only; the facade always refuses.
  await writeFile(join(root, 'src/service-linux-bot-installation.js'), `
    export const linuxBotInstallation = () => {
      globalThis.selections += 1;
      return Object.freeze({ binding: Object.freeze({ ...globalThis.binding }), acquire() {
        globalThis.acquisitions += 1;
        return Object.freeze({ [globalThis.binding.operation]() {
          throw Object.assign(new Error('bot facade refusal only'), { code: 'SERVICE_ACCESS_DENIED', writes: 0, ambiguous: false });
        } });
      } });
    };
  `);
  const sha = (value) => createHash('sha256').update(canonicalJsonBytes(value, REQUEST_LIMITS)).digest('hex');
  const value = (operation, target = request.target) => ({ ...request, target,
    ...deniedRequests.find(([name, fields]) => name === operation && fields.acceptServiceDisruption !== false)[1] });
  const item = (name, operation, fields = {}) => {
    const body = fields.value ?? value(operation);
    return { name, operation, value: body, binding: { operation, requestSha256: sha(body) }, selections: 0, acquisitions: 0,
      code: 'SERVICE_UNSUPPORTED', ...fields };
  };
  const cases = [
    item('matching install', 'install', { selections: 1, acquisitions: 1, code: 'SERVICE_ACCESS_DENIED' }),
    item('matching uninstall', 'uninstall', { selections: 1, acquisitions: 1, code: 'SERVICE_ACCESS_DENIED' }),
    item('matching status', 'status', { value: request, selections: 1, acquisitions: 1, code: 'SERVICE_ACCESS_DENIED' }),
    item('status of a daemon', 'status', { value: { ...request, target: FIRST_INSTALL_TARGET } }),
    item('matching recover', 'recover', { selections: 1, acquisitions: 1, code: 'SERVICE_ACCESS_DENIED' }),
    ...['update', 'rollback'].map((operation) => item(`matching ${operation}`, operation,
      { selections: 1, acquisitions: 1, code: 'SERVICE_ACCESS_DENIED' })),
    item('binding for another operation', 'install', { selections: 1,
      binding: { operation: 'uninstall', requestSha256: sha(value('install')) } }),
    item('binding for another request', 'install', { selections: 1,
      binding: { operation: 'install', requestSha256: sha(value('uninstall')) } }),
    item('daemon target', 'uninstall', { value: value('uninstall', FIRST_INSTALL_TARGET) }),
    item('real nonroot', 'install', { uid: 1000, euid: 1000 }),
    item('real UID mismatch', 'install', { uid: 1000 }),
    item('effective UID mismatch', 'install', { euid: 1000 }),
    item('explicit bytes', 'install', { bytes: true }),
    item('explicit options', 'install', { options: { lifecycleOptions: {} }, code: 'SERVICE_INVALID' }),
    item('arm64 tuple', 'install', { options: { architecture: 'arm64' } }),
    item('malformed request', 'install', { value: {}, code: 'SERVICE_INVALID' }),
  ];
  installationChild(root, `
    import assert from 'node:assert/strict';
    import { PassThrough, Writable } from 'node:stream';
    import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
    let uid = 0, euid = 0;
    process.getuid = () => uid;
    process.geteuid = () => euid;
    process.dlopen = () => { throw new Error('native fallback forbidden'); };
    globalThis.selections = 0;
    const { runServiceEntrypoint } = await import(${JSON.stringify(pathToFileURL(join(root, 'src/service-entrypoint-runtime.js')).href)});
    assert.equal(globalThis.selections, 0, 'import is inert');
    const gated = process.platform === 'linux' && process.arch === 'x64' ? 1 : 0;
    for (const item of ${JSON.stringify(cases)}) {
      uid = item.uid ?? 0;
      euid = item.euid ?? 0;
      Object.assign(globalThis, { selections: 0, acquisitions: 0, binding: item.binding });
      const stdin = new PassThrough({ autoDestroy: false });
      stdin.end(canonicalJsonBytes(item.value));
      const stdout = new Writable({ write(_bytes, _encoding, callback) { callback(); } });
      const { receipt } = await runServiceEntrypoint({ argv: [item.operation], platform: 'linux', architecture: 'x64',
        ...item.options, ...(item.bytes ? { input: canonicalJsonBytes(item.value) } : {}), stdin, stdout });
      assert.equal(globalThis.selections, item.selections * gated, item.name);
      assert.equal(globalThis.acquisitions, item.acquisitions * gated, item.name);
      assert.deepEqual([receipt.code, receipt.writes], [gated || !item.selections ? item.code : 'SERVICE_UNSUPPORTED', 0], item.name);
      stdin.destroy();
    }
  `);
});

test('successor acquisition follows operation, request binding, root identity, daemon target and the existing injection fences only', async (t) => {
  const root = await deniedInstallationPackage(t);
  // Modeled UID values test branch ordering only; the facade always refuses and
  // no native authority, systemd or real root is involved.
  await writeFile(join(root, 'src/service-linux-successor-installation.js'), `
    export const linuxSuccessorInstallation = () => {
      globalThis.successorSelections += 1;
      if (globalThis.successorThrowSelect) throw new Error('private /never/publish');
      return Object.freeze({ binding: Object.freeze({ ...globalThis.successorBinding }), acquire() {
        globalThis.successorAcquisitions += 1;
        globalThis.successorArgumentCounts.push(arguments.length);
        if (globalThis.successorNullFacade) return null;
        if (globalThis.successorBadFacade) return {};
        return Object.freeze({ [globalThis.successorBinding.operation](received) {
          globalThis.successorRuns += 1;
          globalThis.successorReceived = received;
          throw Object.assign(new Error('successor facade refusal only'), { code: 'SERVICE_ACCESS_DENIED', writes: 0, ambiguous: false });
        } });
      } });
    };
  `);
  const daemon = { ...request, target: FIRST_INSTALL_TARGET, expected: existingExpected, acceptServiceDisruption: true };
  const sha = (value) => createHash('sha256').update(canonicalJsonBytes(value, REQUEST_LIMITS)).digest('hex');
  const bound = (value, operation = 'uninstall') => ({ operation, requestSha256: sha(value) });
  // One valid daemon request per successor operation, from the requests the stock refusals use.
  const others = deniedRequests.filter(([operation, fields]) => ['update', 'rollback', 'recover'].includes(operation) &&
    fields.acceptServiceDisruption !== false).map(([operation, fields]) => {
    const value = { ...request, target: FIRST_INSTALL_TARGET, ...fields };
    return { name: `matching daemon ${operation}`, argv: [operation], value, binding: bound(value, operation),
      selections: 1, acquisitions: 1, runs: 1, code: 'SERVICE_ACCESS_DENIED' };
  });
  assert.deepEqual(others.map((item) => item.argv[0]), ['update', 'rollback', 'recover']);
  // The same daemon uninstall, valid for a win32 target, with a slot bound to exactly it:
  // only the target platform keeps the selector from being called.
  const windows = { ...daemon, roles: {
    management: { kind: 'sid', value: 'S-1-5-21-1-2-3-1000' }, bot: { kind: 'sid', value: 'S-1-5-21-1-2-3-1001' },
    recovery: { kind: 'sid', value: 'S-1-5-21-1-2-3-1002' }, daemon: { kind: 'sid', value: 'S-1-5-21-1-2-3-1003' },
    system: { kind: 'sid', value: 'S-1-5-18' } } };
  installationChild(root, `
    import assert from 'node:assert/strict';
    import { PassThrough, Writable } from 'node:stream';
    import { canonicalJson, canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
    let uid = 0, euid = 0, nativeCalls = 0, injectedCalls = 0;
    process.getuid = () => uid;
    process.geteuid = () => euid;
    process.dlopen = () => { nativeCalls += 1; throw new Error('native fallback forbidden'); };
    Object.assign(globalThis, { successorSelections: 0, successorAcquisitions: 0, successorRuns: 0, successorArgumentCounts: [] });
    const { runServiceEntrypoint } = await import(${JSON.stringify(pathToFileURL(join(root, 'src/service-entrypoint-runtime.js')).href)});
    assert.equal(globalThis.successorSelections, 0, 'import is inert');
    const daemon = ${JSON.stringify(daemon)};
    const bot = { ...daemon, target: { component: 'bot' } };
    const rootRoute = process.platform === 'linux' && process.arch === 'x64';
    const matching = ${JSON.stringify(bound(daemon))};
    const cases = [
      { name: 'matching daemon uninstall', selections: 1, acquisitions: 1, runs: 1, code: 'SERVICE_ACCESS_DENIED' },
      ...${JSON.stringify(others)},
      { name: 'null facade is a clean denial', nullFacade: true, selections: 1, acquisitions: 1, code: 'SERVICE_UNSUPPORTED' },
      { name: 'malformed facade after acquire', badFacade: true, selections: 1, acquisitions: 1, code: 'SERVICE_IO_FAILED', ambiguous: true },
      { name: 'throwing slot', throwSelect: true, selections: 1, code: 'SERVICE_IO_FAILED', ambiguous: true },
      { name: 'binding for another operation', binding: ${JSON.stringify(bound(daemon, 'rollback'))}, selections: 1, code: 'SERVICE_UNSUPPORTED' },
      { name: 'binding for another request', binding: ${JSON.stringify(bound({ ...daemon, acceptServiceDisruption: false }))}, selections: 1, code: 'SERVICE_UNSUPPORTED' },
      { name: 'bot target with a matching binding', value: bot, binding: ${JSON.stringify(bound({ ...daemon, target: { component: 'bot' } }))}, code: 'SERVICE_UNSUPPORTED' },
      { name: 'real nonroot', uid: 1000, euid: 1000, code: 'SERVICE_UNSUPPORTED' },
      { name: 'real UID mismatch', uid: 1000, code: 'SERVICE_UNSUPPORTED' },
      { name: 'effective UID mismatch', euid: 1000, code: 'SERVICE_UNSUPPORTED' },
      { name: 'explicit bytes', options: { input: canonicalJsonBytes(daemon) }, code: 'SERVICE_UNSUPPORTED' },
      { name: 'explicit options', options: { lifecycleOptions: {} }, code: 'SERVICE_INVALID' },
      { name: 'injected lifecycle', options: { lifecycle: { uninstall() {
        injectedCalls += 1;
        throw Object.assign(new Error('injected refusal only'), { code: 'SERVICE_STALE', writes: 0, ambiguous: false });
      } } }, code: 'SERVICE_STALE' },
      { name: 'arm64 tuple', options: { architecture: 'arm64' }, code: 'SERVICE_UNSUPPORTED' },
      { name: 'win32 tuple', options: { platform: 'win32' }, value: {}, code: 'SERVICE_INVALID' },
      { name: 'valid win32 target', options: { platform: 'win32' }, win32: true,
        value: ${JSON.stringify(windows)}, binding: ${JSON.stringify(bound(windows))} },
      { name: 'malformed request', value: {}, code: 'SERVICE_INVALID' },
    ];
    for (const item of cases) {
      uid = item.uid ?? 0;
      euid = item.euid ?? 0;
      Object.assign(globalThis, { successorSelections: 0, successorAcquisitions: 0, successorRuns: 0, successorArgumentCounts: [],
        successorBinding: item.binding ?? matching, successorThrowSelect: item.throwSelect === true,
        successorNullFacade: item.nullFacade === true, successorBadFacade: item.badFacade === true, successorReceived: undefined });
      const stdin = new PassThrough({ autoDestroy: false });
      stdin.end(canonicalJsonBytes(item.value ?? daemon));
      const chunks = [];
      const stdout = new Writable({ write(bytes, _encoding, callback) { chunks.push(Buffer.from(bytes)); callback(); } });
      const options = { argv: item.argv ?? ['uninstall'], platform: 'linux', architecture: 'x64', ...item.options, stdin, stdout };
      if (item.options?.input !== undefined) options.stdin = new Proxy({}, { get() { assert.fail('supplied bytes must not inspect stdin'); } });
      const result = await runServiceEntrypoint(options);
      const gated = rootRoute ? 1 : 0;
      assert.equal(globalThis.successorSelections, (item.selections ?? 0) * gated, item.name);
      assert.equal(globalThis.successorAcquisitions, (item.acquisitions ?? 0) * gated, item.name);
      assert.deepEqual(globalThis.successorArgumentCounts, item.acquisitions && gated ? [0] : [], item.name);
      assert.equal(globalThis.successorRuns, (item.runs ?? 0) * gated, item.name);
      if (item.win32) {
        // Whatever the win32 host answers, the slot was not consulted (the counters above).
        assert.notEqual(result.receipt.code, 'SERVICE_ACCESS_DENIED', item.name);
      } else if (gated || !item.selections) {
        assert.equal(result.receipt.code, item.code, item.name);
        assert.equal(result.receipt.ambiguous, item.ambiguous === true, item.name);
        assert.equal(result.receipt.writes, 0, item.name);
        assert.equal(Buffer.concat(chunks).toString(), canonicalJson(result.receipt) + '\\n', item.name);
        assert.equal(Buffer.concat(chunks).includes(Buffer.from('/never/publish')), false, item.name);
      }
      if (item.runs && gated) assert.deepEqual(globalThis.successorReceived, item.value ?? daemon, item.name);
      stdin.destroy();
    }
    assert.equal(injectedCalls, 1, 'the injected lifecycle is invoked only once');
    assert.equal(nativeCalls, 0);
  `);
});
