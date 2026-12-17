import assert from 'node:assert/strict';
import test from 'node:test';
import { Duplex } from 'node:stream';
import { createStatusTransport } from '../src/service-status-transport.js';
import {
  STATUS_MESSAGE_TYPE,
  STATUS_PROTOCOL,
  createStatusProtocolEndpoint,
} from '../src/service-status-protocol.js';

// Real in-memory duplex I/O only: no host qualification, native cleanup, process
// exit, command execution, production activation, or deployment evidence.
const { CHECK, INVOKE, STOP, RESULT, DONE, ACK } = STATUS_MESSAGE_TYPE;
const NONCE = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
const EMPTY = Buffer.alloc(0);
const FRAME_BYTES = STATUS_PROTOCOL.headerBytes + STATUS_PROTOCOL.maximumChunkBytes;
const turn = () => new Promise((resolve) => setImmediate(resolve));

async function until(predicate) {
  for (let count = 0; count < 20000; count += 1) {
    if (predicate()) return;
    await turn();
  }
  assert.fail('asynchronous test condition did not become true');
}

function pair(t, { fragmentBytes = 113, highWaterMark = 1 } = {}) {
  function make() {
    const stream = new Duplex({
      allowHalfOpen: true,
      autoDestroy: false,
      readableHighWaterMark: FRAME_BYTES,
      writableHighWaterMark: highWaterMark,
      read() {},
      write(bytes, encoding, callback) {
        const snapshot = Buffer.from(bytes);
        let offset = 0;
        const send = () => {
          if (stream.peer.destroyed) {
            callback(new Error('test peer closed'));
            return;
          }
          const end = Math.min(offset + fragmentBytes, snapshot.length);
          stream.peer.push(snapshot.subarray(offset, end));
          offset = end;
          if (offset === snapshot.length) setImmediate(callback);
          else setImmediate(send);
        };
        setImmediate(send);
      },
      final(callback) {
        setImmediate(() => { stream.peer.push(null); callback(); });
      },
      destroy(error, callback) {
        stream.destroyCalls += 1;
        setImmediate(() => callback(error));
      },
    });
    stream.destroyCalls = 0;
    stream.handoffs = [];
    const write = stream.write.bind(stream);
    stream.write = (bytes, callback) => {
      stream.handoffs.push(Buffer.from(bytes));
      return write(bytes, callback);
    };
    // These caller-owned listeners must survive transport disposal/cleanup.
    stream.callerErrors = [];
    stream.on('error', (error) => { stream.callerErrors.push(error); });
    return stream;
  }
  const left = make();
  const right = make();
  left.peer = right;
  right.peer = left;
  t.after(() => { left.destroy(); right.destroy(); });
  return { left, right };
}

function transport(stream, role, onEvent = () => {}, ownership = 'borrowed') {
  return createStatusTransport({ stream, nonce: NONCE, role, ownership, onEvent });
}

function request(endpoint, payload = Buffer.from('check'), requestId = 1n, type = CHECK) {
  endpoint.enqueue({ type, requestId, payload });
}

function rawFrame(type, payload = EMPTY, requestId = 0n, role = 'requester') {
  const endpoint = createStatusProtocolEndpoint({ nonce: NONCE, role });
  endpoint.enqueue({ type, requestId, payload });
  return endpoint.pull(FRAME_BYTES);
}

function writeRaw(stream, bytes) {
  return new Promise((resolve, reject) => {
    stream.write(bytes, (error) => { if (error) reject(error); else resolve(); });
  });
}

// Use a real Duplex's write/buffer/read path, but independently retain its user
// callback and native drain event. This permits both acknowledgement orderings
// without substituting an EventEmitter for the transport under test.
function gateWrites(stream) {
  const write = stream.write;
  const emit = stream.emit;
  const callbacks = [];
  let drains = 0;
  let open = false;
  stream.emit = function (event, ...args) {
    if (event === 'drain' && !open) { drains += 1; return true; }
    return emit.call(this, event, ...args);
  };
  stream.write = (bytes, callback) => {
    write(bytes, (error) => {
      if (open) callback(error);
      else callbacks.push((callbackError = error) => callback(callbackError));
    });
    return false;
  };
  return {
    get callbacks() { return callbacks.length; },
    get drains() { return drains; },
    callback(error) { assert.ok(callbacks.length > 0); callbacks.shift()(error); },
    drain() { assert.ok(drains > 0); drains -= 1; emit.call(stream, 'drain'); },
    open() {
      open = true;
      stream.write = write;
      stream.emit = emit;
      for (const callback of callbacks.splice(0)) callback();
      if (drains > 0) { drains = 0; emit.call(stream, 'drain'); }
    },
  };
}

function types(stream) {
  return stream.handoffs.map((bytes) => bytes[5]);
}

function ownershipProbe(stream, role = 'requester', onEvent = () => {}, ownership = 'borrowed') {
  const callers = new Map();
  for (const name of ['readable', 'end', 'drain', 'error', 'close']) {
    stream.on(name, () => {});
    callers.set(name, stream.listeners(name));
  }
  const endpoint = transport(stream, role, onEvent, ownership);
  const owned = new Map();
  for (const [name, listeners] of callers) {
    const added = stream.listeners(name).filter((listener) => !listeners.includes(listener));
    assert.equal(added.length, 1, `one transport-owned ${name} listener`);
    owned.set(name, added[0]);
  }
  const observation = { settled: false, value: null };
  endpoint.ownershipSettled.then((value) => {
    observation.settled = true;
    observation.value = value;
  });
  return {
    endpoint,
    observation,
    guardsPresent() {
      for (const name of ['error', 'close', 'drain']) {
        assert.ok(stream.listeners(name).includes(owned.get(name)), `own ${name} guard retained`);
      }
    },
    async retired(drain = 'satisfied') {
      const value = await endpoint.ownershipSettled;
      assert.equal(Object.isFrozen(value), true);
      assert.deepEqual(value, {
        state: 'settled', closeObserved: true, callbacksRetired: true,
        drain, listenersRetired: true,
      });
      assert.equal(endpoint.evidence.pendingFrameBytes, 0);
      for (const [name, listener] of owned) {
        assert.equal(stream.listeners(name).includes(listener), false, `own ${name} listener retired`);
        for (const caller of callers.get(name)) {
          assert.ok(stream.listeners(name).includes(caller), `caller ${name} listener preserved`);
        }
      }
      assert.equal(await endpoint.ownershipSettled, value, 'stable single settlement record');
      return value;
    },
  };
}

test('explicit stream ownership and binary role/nonce validation precede listener installation', (t) => {
  const { left } = pair(t);
  const before = left.eventNames().map((name) => [name, left.listenerCount(name)]);
  const options = { stream: left, nonce: NONCE, role: 'requester', onEvent() {} };
  assert.throws(() => createStatusTransport(options), /ownership/);
  assert.throws(() => createStatusTransport({ ...options, ownership: 'shared' }), /ownership/);
  assert.throws(() => createStatusTransport({ ...options, ownership: 'borrowed', role: 'host' }),
    { code: 'SERVICE_STATUS_PROTOCOL_ROLE' });
  assert.throws(() => createStatusTransport({ ...options, ownership: 'borrowed', nonce: EMPTY }),
    { code: 'SERVICE_STATUS_PROTOCOL_NONCE' });
  assert.throws(() => createStatusTransport({ ...options, ownership: 'borrowed', onEvent: null }),
    /duplex/);
  assert.deepEqual(left.eventNames().map((name) => [name, left.listenerCount(name)]), before);
  const objects = new Duplex({ objectMode: true, read() {}, write(bytes, encoding, callback) { callback(); } });
  assert.throws(() => createStatusTransport({ ...options, stream: objects, ownership: 'borrowed' }), /duplex/);
  objects.destroy();
});

test('prepared transport sends no bytes and rollback removes install-then-throw listeners without destroying acquisition streams', async (t) => {
  const { left } = pair(t);
  const errors = left.listeners('error');
  const originalOn = left.on;
  left.on = function (event, listener) {
    originalOn.call(this, event, listener);
    if (event === 'close') throw new Error('installed close observer then failed');
    return this;
  };
  const endpoint = createStatusTransport({ stream: left, nonce: NONCE, role: 'requester',
    ownership: 'owned', deferred: true, onEvent() {} });
  assert.throws(() => endpoint.prepare());
  left.on = originalOn;
  await endpoint.rollback();
  assert.equal(left.destroyed, false);
  assert.equal(left.handoffs.length, 0);
  assert.deepEqual(left.listeners('error'), errors);
  assert.throws(() => endpoint.activate(), TypeError);
});

test('prepared transport cannot dispatch or write before explicit activation', async (t) => {
  const { left } = pair(t);
  const endpoint = createStatusTransport({ stream: left, nonce: NONCE, role: 'requester',
    ownership: 'owned', deferred: true, onEvent() {} });
  endpoint.prepare();
  request(endpoint);
  await turn();
  assert.equal(left.handoffs.length, 0);
  await endpoint.rollback();
  assert.equal(left.destroyed, false);
});

test('asynchronous fragmented duplex carries correlated requests/results, backpressure, ACK and normal EOF', async (t) => {
  const { left, right } = pair(t, { fragmentBytes: 37 });
  const requested = Buffer.alloc(90001, 0x35);
  const result = Buffer.alloc(130007, 0xa7);
  const received = [];
  const responderEvents = [];
  const requester = transport(left, 'requester', (event) => {
    received.push(event);
    if (event.type === RESULT) requester.done(Buffer.from('protocol only'));
  });
  const responder = transport(right, 'responder', (event) => {
    responderEvents.push(event);
    if (event.type === INVOKE) responder.respond(event.requestId, result);
    if (event.type === DONE) responder.acknowledge();
  });
  request(requester, requested, 9n, INVOKE);
  const [sent, replied] = await Promise.all([requester.delivery, responder.delivery]);
  assert.equal(sent.ok, true);
  assert.equal(replied.ok, true);
  assert.deepEqual(received.map((event) => event.type), [RESULT, ACK]);
  assert.equal(received[0].requestId, 9n);
  assert.deepEqual(received[0].payload, result);
  assert.equal(received[0].canceled, false);
  assert.deepEqual(responderEvents.map((event) => event.type), [INVOKE, DONE]);
  assert.deepEqual(responderEvents[0].payload, requested);
  for (const stream of [left, right]) {
    assert.ok(stream.handoffs.length > 1);
    stream.handoffs.forEach((bytes, index) => {
      assert.ok(bytes.length <= FRAME_BYTES);
      assert.equal(bytes.readBigUInt64BE(24), BigInt(index + 1));
    });
  }
  assert.equal(sent.readableEnded, false);
  assert.equal(sent.closeObserved, false);
  left.end();
  right.end();
  await until(() => requester.evidence.readableEnded && responder.evidence.readableEnded);
  assert.equal(requester.evidence.failure, null);
  assert.equal(responder.evidence.failure, null);
  assert.equal(left.destroyed, false);
  assert.equal(right.destroyed, false);
  assert.equal(requester.evidence.closeObserved, false);
});

test('responder can originate DONE; requester explicitly ACKs without inventing a result', async (t) => {
  const { left, right } = pair(t, { fragmentBytes: 1 });
  const events = [];
  const requester = transport(left, 'requester', (event) => {
    events.push(event);
    if (event.type === DONE) requester.acknowledge();
  });
  const responder = transport(right, 'responder');
  responder.done();
  assert.equal((await requester.delivery).ok, true);
  assert.equal((await responder.delivery).ok, true);
  assert.deepEqual(events.map((event) => event.type), [DONE]);
  assert.deepEqual(types(left), [ACK]);
  assert.deepEqual(types(right), [DONE]);
});

test('a true write return requires its callback but does not wait for a nonexistent drain', async (t) => {
  const { left, right } = pair(t, { highWaterMark: FRAME_BYTES * 2 });
  let drains = 0;
  left.on('drain', () => { drains += 1; });
  right.on('drain', () => { drains += 1; });
  const requester = ownershipProbe(left);
  const responder = ownershipProbe(right, 'responder', (event) => {
    if (event.type === DONE) responder.endpoint.acknowledge();
  });
  requester.endpoint.done();
  assert.equal((await requester.endpoint.delivery).ok, true);
  assert.equal((await responder.endpoint.delivery).ok, true);
  assert.equal(requester.observation.settled, false);
  assert.equal(responder.observation.settled, false);
  left.destroy();
  right.destroy();
  await requester.retired();
  await responder.retired();
  assert.equal(drains, 0);
});

test('no second pull/write before delayed callback AND drain, in either order', async (t) => {
  const { left, right } = pair(t, { fragmentBytes: 4093 });
  const gate = gateWrites(left);
  t.after(() => gate.open());
  const events = [];
  const requester = transport(left, 'requester', (event) => { events.push(event); });
  const responder = transport(right, 'responder', (event) => {
    if (event.type === CHECK) responder.respond(event.requestId, Buffer.from('real result'));
    if (event.type === DONE) responder.acknowledge();
  });
  request(requester, Buffer.alloc(80000, 0x51));
  await until(() => gate.callbacks === 1 && gate.drains === 1);
  assert.equal(left.handoffs.length, 1);
  assert.equal(events.length, 0);
  gate.callback();
  await turn();
  await turn();
  assert.equal(left.handoffs.length, 1, 'callback alone must not release the frame');
  assert.ok(requester.evidence.pendingFrameBytes > 0);
  gate.drain();
  await until(() => left.handoffs.length === 2 && gate.callbacks === 1 && gate.drains === 1);
  gate.drain();
  await turn();
  await turn();
  assert.equal(left.handoffs.length, 2, 'drain alone must not release the frame');
  assert.ok(requester.evidence.pendingFrameBytes > 0);
  gate.callback();
  gate.open();
  await until(() => events.some((event) => event.type === RESULT) && requester.evidence.pendingFrameBytes === 0);
  requester.done();
  assert.equal((await requester.delivery).ok, true);
  assert.equal((await responder.delivery).ok, true);
  assert.deepEqual(types(left), [CHECK, CHECK, DONE]);
});

test('synchronous callback and drain before write returns are safe and never reenter write', async (t) => {
  const { left, right } = pair(t);
  let writing = false;
  left.write = (bytes, callback) => {
    assert.equal(writing, false);
    writing = true;
    left.handoffs.push(Buffer.from(bytes));
    right.push(Buffer.from(bytes));
    callback();
    left.emit('drain');
    writing = false;
    return false;
  };
  const requester = transport(left, 'requester', (event) => {
    if (event.type === RESULT) requester.done();
  });
  const responder = transport(right, 'responder', (event) => {
    if (event.type === CHECK) responder.respond(event.requestId, EMPTY);
    if (event.type === DONE) responder.acknowledge();
  });
  request(requester, Buffer.alloc(70000));
  assert.equal((await requester.delivery).ok, true);
  assert.equal((await responder.delivery).ok, true);
  assert.deepEqual(types(left), [CHECK, CHECK, DONE]);
});

test('a throw after a synchronous write callback remains failure, not successful handoff', async (t) => {
  const { left } = pair(t);
  const primary = new Error('throw after callback');
  left.write = (bytes, callback) => {
    left.handoffs.push(Buffer.from(bytes));
    callback();
    left.emit('drain');
    throw primary;
  };
  const requester = transport(left, 'requester');
  request(requester, Buffer.alloc(70000));
  const receipt = await requester.delivery;
  assert.equal(receipt.ok, false);
  assert.equal(receipt.failure, primary);
  await turn();
  await turn();
  assert.equal(left.handoffs.length, 1);
  assert.throws(() => requester.stop(EMPTY), (error) => error === primary);
});

for (const callbackFailure of [false, true]) {
  test(`${callbackFailure ? 'write callback failure' : 'nextTick error after callback'} prevents another pull`, async (t) => {
    const { left } = pair(t);
    const primary = new Error('first write failed');
    const secondary = new Error('secondary stream error');
    left.write = (bytes, callback) => {
      left.handoffs.push(Buffer.from(bytes));
      callback(callbackFailure ? primary : undefined);
      process.nextTick(() => left.emit('error', callbackFailure ? secondary : primary));
      return true;
    };
    const endpoint = transport(left, 'requester');
    request(endpoint, Buffer.alloc(70000));
    const receipt = await endpoint.delivery;
    await turn();
    await turn();
    assert.equal(receipt.failure, primary);
    assert.equal(endpoint.evidence.failure, primary);
    assert.equal(left.handoffs.length, 1);
    assert.equal(endpoint.evidence.outboundDelivered, false);
    assert.throws(() => request(endpoint, EMPTY, 2n), (error) => error === primary);
  });
}

test('settled ACK plus normal EOF retains its accepted frame until callback and drain', async (t) => {
  const { left, right } = pair(t, { fragmentBytes: 3 });
  const gate = gateWrites(right);
  t.after(() => gate.open());
  const requester = transport(left, 'requester');
  const responder = transport(right, 'responder', (event) => {
    if (event.type === DONE) responder.acknowledge();
  });
  let deliveryResolved = false;
  responder.delivery.then(() => { deliveryResolved = true; });
  requester.done();
  await until(() => requester.evidence.protocolSettled && gate.callbacks === 1 && gate.drains === 1);
  assert.equal(responder.evidence.protocolSettled, true);
  assert.equal(responder.evidence.outboundDelivered, false);
  assert.equal(responder.evidence.pendingFrameBytes, STATUS_PROTOCOL.headerBytes);
  left.end();
  await until(() => responder.evidence.readableEnded);
  assert.equal(responder.evidence.failure, null);
  assert.equal(deliveryResolved, false);
  assert.equal(responder.evidence.pendingFrameBytes, STATUS_PROTOCOL.headerBytes);
  gate.callback();
  await turn();
  assert.equal(deliveryResolved, false);
  gate.drain();
  const receipt = await responder.delivery;
  assert.equal(receipt.ok, true);
  assert.equal(receipt.readableEnded, true);
  assert.equal(receipt.pendingFrameBytes, 0);
  assert.equal(receipt.closeObserved, false);
  right.end();
  await until(() => requester.evidence.readableEnded);
  assert.equal(requester.evidence.failure, null);
});

for (const [label, bytes] of [
  ['partial header', rawFrame(STOP, Buffer.from('reason')).subarray(0, 17)],
  ['partial body', rawFrame(STOP, Buffer.from('reason')).subarray(0, 42)],
]) {
  test(`${label} EOF poisons the transport and denies all subsequent forward work`, async (t) => {
    const { left, right } = pair(t, { fragmentBytes: 1 });
    const events = [];
    const endpoint = transport(left, 'requester', (event) => { events.push(event); });
    await writeRaw(right, bytes);
    right.end();
    const receipt = await endpoint.delivery;
    assert.equal(receipt.ok, false);
    assert.equal(receipt.readableEnded, true);
    assert.equal(receipt.failure.code, 'SERVICE_STATUS_PROTOCOL_PARTIAL_EOF');
    assert.equal(receipt.protocolSettled, false);
    assert.equal(events.length, 0);
    assert.throws(() => request(endpoint), (error) => error === receipt.failure);
    assert.equal(left.handoffs.length, 0);
  });
}

test('clean but premature EOF is not protocol or delivery settlement', async (t) => {
  const { left, right } = pair(t);
  const endpoint = transport(left, 'responder');
  right.end();
  const receipt = await endpoint.delivery;
  assert.equal(receipt.failure.code, 'SERVICE_STATUS_PROTOCOL_PREMATURE_EOF');
  assert.equal(receipt.protocolSettled, false);
  assert.equal(receipt.outboundDelivered, false);
  assert.equal(receipt.closeObserved, false);
  assert.equal(left.destroyed, false);
});

test('replay keeps the protocol error primary and emits no new request grant', async (t) => {
  const { left, right } = pair(t, { fragmentBytes: 13 });
  const events = [];
  const endpoint = transport(left, 'responder', (event) => { events.push(event); });
  const bytes = rawFrame(CHECK, Buffer.from('one admitted request'), 1n);
  await writeRaw(right, bytes);
  await until(() => events.length === 1);
  await writeRaw(right, bytes);
  const receipt = await endpoint.delivery;
  assert.equal(receipt.failure.code, 'SERVICE_STATUS_PROTOCOL_SEQUENCE');
  assert.equal(events.length, 1);
  left.emit('error', new Error('secondary I/O error'));
  assert.equal(endpoint.evidence.failure, receipt.failure);
  assert.throws(() => endpoint.respond(1n, EMPTY), (error) => error === receipt.failure);
  assert.equal(left.handoffs.length, 0);
});

test('protocol error in the same input batch cannot grant a preceding request event', async (t) => {
  const { left, right } = pair(t, { fragmentBytes: FRAME_BYTES });
  const events = [];
  const endpoint = transport(left, 'responder', (event) => { events.push(event); });
  const bytes = rawFrame(CHECK, EMPTY, 1n);
  await writeRaw(right, Buffer.concat([bytes, bytes]));
  assert.equal((await endpoint.delivery).failure.code, 'SERVICE_STATUS_PROTOCOL_SEQUENCE');
  assert.equal(events.length, 0);
});

for (const mode of ['coalesced', 'fragmented ACK', 'separate tail']) {
  test(`ACK plus 1..39 trailing bytes fails without EOF or delivery despite actual drain: ${mode}`, async (t) => {
    for (let length = 1; length < STATUS_PROTOCOL.headerBytes; length += 1) {
      const { left, right } = pair(t, { fragmentBytes: FRAME_BYTES });
      const gate = gateWrites(left);
      t.after(() => gate.open());
      const events = [];
      let peerDrains = 0;
      right.on('drain', () => { peerDrains += 1; });
      const requester = transport(left, 'requester', (event) => { events.push(event); });
      let deliveryResolved = false;
      requester.delivery.then(() => { deliveryResolved = true; });
      requester.done();
      await until(() => gate.callbacks === 1 && gate.drains === 1);
      const peer = createStatusProtocolEndpoint({ nonce: NONCE, role: 'responder' });
      assert.deepEqual(peer.receive(left.handoffs[0]).map((event) => event.type), [DONE]);
      peer.enqueue({ type: ACK, requestId: 0n, payload: EMPTY });
      const ack = peer.pull(FRAME_BYTES);
      const tail = Buffer.alloc(length);
      if (mode !== 'separate tail') {
        gate.callback();
        gate.drain();
        await until(() => requester.evidence.pendingFrameBytes === 0);
        assert.equal(deliveryResolved, false);
      }
      if (mode === 'fragmented ACK') {
        await writeRaw(right, ack.subarray(0, 39));
        assert.equal(events.length, 0);
        assert.equal(deliveryResolved, false);
        await writeRaw(right, Buffer.concat([ack.subarray(39), tail]));
      } else if (mode === 'separate tail') {
        await writeRaw(right, ack);
        await until(() => events.length === 1);
        assert.equal(events[0].type, ACK);
        assert.equal(deliveryResolved, false, 'peer ACK cannot replace local callback/drain');
        await writeRaw(right, tail);
      } else {
        await writeRaw(right, Buffer.concat([ack, tail]));
      }
      const receipt = await requester.delivery;
      assert.equal(receipt.ok, false, `tail ${length}`);
      assert.equal(receipt.failure.code, 'SERVICE_STATUS_PROTOCOL_SETTLED');
      assert.equal(receipt.outboundDelivered, false);
      assert.equal(receipt.readableEnded, false);
      assert.equal(receipt.closeObserved, false);
      assert.equal(events.length, mode === 'separate tail' ? 1 : 0);
      assert.ok(peerDrains > 0, 'real peer Duplex writes encountered and relieved backpressure');
      if (mode === 'separate tail') {
        gate.callback();
        gate.drain();
      }
      await until(() => requester.evidence.pendingFrameBytes === 0);
      assert.equal(requester.evidence.failure, receipt.failure);
      assert.equal(requester.evidence.outboundDelivered, false);
      assert.throws(() => request(requester), (error) => error === receipt.failure);
      assert.equal(left.handoffs.length, 1);
      assert.equal(left.destroyed, false);
      assert.equal(right.destroyed, false);
      gate.open();
    }
  });
}

for (const asynchronous of [false, true]) {
  test(`event callback ${asynchronous ? 'rejection' : 'throw'} is observed without an unhandled rejection`, async (t) => {
    const { left, right } = pair(t);
    const primary = new Error('application event failed');
    const endpoint = transport(left, 'responder', asynchronous
      ? async () => { throw primary; }
      : () => { throw primary; });
    await writeRaw(right, rawFrame(CHECK, EMPTY, 1n));
    const receipt = await endpoint.delivery;
    assert.equal(receipt.failure, primary);
    await turn();
    await turn();
    assert.throws(() => endpoint.respond(1n, EMPTY), (error) => error === primary);
    assert.equal(left.handoffs.length, 0);
    assert.equal(left.destroyed, false);
  });
}

test('first stream failure survives pending callback, later error and actual close races', async (t) => {
  const { left } = pair(t);
  const gate = gateWrites(left);
  t.after(() => gate.open());
  const endpoint = transport(left, 'requester');
  request(endpoint, Buffer.alloc(70000));
  await until(() => gate.callbacks === 1 && gate.drains === 1);
  const primary = new Error('first I/O failure');
  const secondary = new Error('destroy failure');
  let closeArgument;
  left.on('close', (hadError) => { closeArgument = hadError; });
  left.emit('error', primary);
  left.destroy(secondary); // caller-owned action, never transport disposal
  gate.callback();
  gate.drain();
  const receipt = await endpoint.delivery;
  const close = await endpoint.closed;
  assert.equal(receipt.failure, primary);
  assert.equal(close.failure, primary);
  assert.equal(close.closeObserved, true);
  assert.equal(close.closeHadError, true);
  assert.equal(closeArgument, undefined, 'generic Duplex does not supply Socket close hadError');
  assert.equal(left.errored, secondary);
  assert.equal(close.destroyRequested, false);
  assert.equal(endpoint.evidence.outboundDelivered, false);
  assert.equal(left.handoffs.length, 1);
  assert.ok(left.callerErrors.includes(primary));
  assert.ok(left.callerErrors.includes(secondary));
});

test('actual close before its nextTick error is primary and leaves caller listeners intact', async (t) => {
  const { left } = pair(t);
  const later = new Error('error after close');
  const callerClose = () => { process.nextTick(() => left.emit('error', later)); };
  left.on('close', callerClose);
  const callerError = left.listeners('error')[0];
  const endpoint = transport(left, 'requester');
  left.destroy();
  const close = await endpoint.closed;
  await turn();
  assert.equal(close.failure.code, 'SERVICE_STATUS_TRANSPORT_CLOSED');
  assert.equal(endpoint.evidence.failure, close.failure);
  assert.ok(left.callerErrors.includes(later));
  assert.ok(left.listeners('close').includes(callerClose));
  assert.ok(left.listeners('error').includes(callerError));
});

test('borrowed disposal never ends/destroys the stream or removes caller-owned listeners', async (t) => {
  const { left } = pair(t);
  const listeners = new Map();
  for (const name of ['readable', 'end', 'drain', 'close', 'error']) {
    const listener = () => {};
    listeners.set(name, listener);
    left.on(name, listener);
  }
  const endpoint = transport(left, 'requester');
  let closeResolved = false;
  endpoint.closed.then(() => { closeResolved = true; });
  endpoint.dispose();
  endpoint.dispose();
  const receipt = await endpoint.delivery;
  assert.equal(receipt.failure.code, 'SERVICE_STATUS_TRANSPORT_DISPOSED');
  await turn();
  assert.equal(closeResolved, false);
  assert.equal(left.destroyed, false);
  assert.equal(left.writableEnded, false);
  assert.equal(left.destroyCalls, 0);
  for (const [name, listener] of listeners) assert.ok(left.listeners(name).includes(listener));
  const later = new Error('borrowed stream still guarded');
  left.emit('error', later);
  assert.equal(endpoint.evidence.failure, receipt.failure);
  assert.throws(() => request(endpoint), (error) => error === receipt.failure);
});

test('owned disposal destroys exactly once and waits for actual asynchronous close evidence', async (t) => {
  const { left } = pair(t);
  const callerError = left.listeners('error')[0];
  const endpoint = transport(left, 'requester', () => {}, 'owned');
  let closeResolved = false;
  endpoint.closed.then(() => { closeResolved = true; });
  endpoint.dispose();
  endpoint.dispose();
  assert.equal(left.destroyCalls, 1);
  assert.equal(endpoint.evidence.destroyRequested, true);
  assert.equal(endpoint.evidence.closeObserved, false);
  assert.equal(closeResolved, false);
  assert.equal((await endpoint.delivery).ok, false);
  const close = await endpoint.closed;
  assert.equal(close.closeObserved, true);
  assert.equal(close.failure.code, 'SERVICE_STATUS_TRANSPORT_DISPOSED');
  assert.equal(close.protocolSettled, false);
  assert.equal(close.outboundDelivered, false);
  await turn();
  assert.ok(left.listeners('error').includes(callerError));
});

test('borrowed pending writes are still observed on disposal without another frame or implicit close', async (t) => {
  const { left } = pair(t);
  const gate = gateWrites(left);
  t.after(() => gate.open());
  const endpoint = transport(left, 'requester');
  request(endpoint, Buffer.alloc(70000));
  await until(() => gate.callbacks === 1 && gate.drains === 1);
  endpoint.dispose();
  const receipt = await endpoint.delivery;
  assert.equal(receipt.failure.code, 'SERVICE_STATUS_TRANSPORT_DISPOSED');
  assert.ok(endpoint.evidence.pendingFrameBytes > 0);
  gate.callback();
  gate.drain();
  await until(() => endpoint.evidence.pendingFrameBytes === 0);
  assert.equal(left.handoffs.length, 1);
  assert.equal(left.destroyed, false);
  assert.equal(left.writableEnded, false);
  assert.equal(left.destroyCalls, 0);
  assert.equal(endpoint.evidence.closeObserved, false);
  assert.equal(endpoint.evidence.failure, receipt.failure);
});

test('owned disposal after successful local delivery keeps stream close independent', async (t) => {
  const { left, right } = pair(t);
  const requester = transport(left, 'requester', () => {}, 'owned');
  const responder = transport(right, 'responder', (event) => {
    if (event.type === DONE) responder.acknowledge();
  });
  requester.done();
  assert.equal((await requester.delivery).ok, true);
  assert.equal((await responder.delivery).ok, true);
  assert.equal(requester.evidence.closeObserved, false);
  requester.dispose();
  requester.dispose();
  assert.equal(requester.evidence.closeObserved, false);
  const close = await requester.closed;
  assert.equal(close.ok, true);
  assert.equal(close.protocolSettled, true);
  assert.equal(close.outboundDelivered, true);
  assert.equal(close.closeObserved, true);
  assert.equal(close.failure, null);
  assert.equal(left.destroyCalls, 1);
});

test('a destroy request without a close event never manufactures close evidence', async (t) => {
  const { left } = pair(t);
  const destroy = left.destroy;
  let requests = 0;
  left.destroy = () => { requests += 1; return left; };
  t.after(() => { left.destroy = destroy; left.destroy(); });
  const endpoint = transport(left, 'requester', () => {}, 'owned');
  let closeResolved = false;
  endpoint.closed.then(() => { closeResolved = true; });
  endpoint.dispose();
  endpoint.dispose();
  await turn();
  await turn();
  assert.equal(requests, 1);
  assert.equal(closeResolved, false);
  assert.equal(endpoint.evidence.closeObserved, false);
  assert.equal(endpoint.evidence.outboundDelivered, false);
  assert.equal((await endpoint.delivery).ok, false);
});

for (const eof of [false, true]) {
  test(`clean immediate ACK close ${eof ? 'with EOF' : 'without an end event'} accepts acknowledged bytes before deferred bookkeeping`, async (t) => {
    const { left, right } = pair(t);
    const gate = gateWrites(right);
    t.after(() => gate.open());
    // Real Duplex close on nextTick, deliberately before checkWrite's immediate.
    right._destroy = (error, callback) => { right.destroyCalls += 1; callback(error); };
    const requester = transport(left, 'requester');
    const responder = transport(right, 'responder', (event) => {
      if (event.type === DONE) responder.acknowledge();
    });
    requester.done();
    await until(() => requester.evidence.protocolSettled && gate.callbacks === 1 && gate.drains === 1);
    gate.callback();
    gate.drain();
    assert.equal(responder.evidence.outboundDelivered, false);
    assert.ok(responder.evidence.pendingFrameBytes > 0);
    if (eof) right.push(null);
    right.destroy();
    const close = await responder.closed;
    assert.equal(close.ok, true);
    assert.equal(close.protocolSettled, true);
    assert.equal(close.outboundDelivered, true);
    assert.equal(close.pendingFrameBytes, 0);
    assert.equal(close.closeObserved, true);
    assert.equal(close.failure, null);
    assert.equal((await responder.delivery).ok, true);
    await turn();
    assert.equal(responder.evidence.failure, null);
  });
}

for (const missing of ['both', 'callback', 'drain']) {
  test(`settled ACK plus immediate close still fails with missing ${missing}`, async (t) => {
  const { left, right } = pair(t);
  const gate = gateWrites(right);
  t.after(() => gate.open());
  const requester = transport(left, 'requester');
  const responder = transport(right, 'responder', (event) => {
    if (event.type === DONE) responder.acknowledge();
  });
  requester.done();
  await until(() => requester.evidence.protocolSettled && gate.callbacks === 1 && gate.drains === 1);
  assert.equal(responder.evidence.protocolSettled, true);
  if (missing === 'callback') gate.drain();
  if (missing === 'drain') gate.callback();
  right.destroy();
  const receipt = await responder.delivery;
  assert.equal(receipt.failure.code, 'SERVICE_STATUS_TRANSPORT_CLOSED');
  assert.equal(receipt.protocolSettled, true);
  assert.equal(receipt.outboundDelivered, false);
  assert.equal((await responder.closed).closeObserved, true);
  });
}

test('immediate clean close cannot hide a late STOP still queued behind acknowledged DONE', async (t) => {
  const { left, right } = pair(t, { fragmentBytes: 5 });
  const gate = gateWrites(left);
  t.after(() => gate.open());
  left._destroy = (error, callback) => { left.destroyCalls += 1; callback(error); };
  const requester = transport(left, 'requester');
  const responder = transport(right, 'responder', (event) => {
    if (event.type === DONE) responder.acknowledge();
  });
  requester.done();
  await until(() => left.handoffs.length === 1);
  requester.stop(Buffer.from('queued STOP'));
  await until(() => requester.evidence.protocolSettled && gate.callbacks === 1 && gate.drains === 1);
  gate.callback();
  gate.drain();
  left.destroy();
  const close = await requester.closed;
  assert.equal(close.ok, false);
  assert.equal(close.protocolSettled, true);
  assert.equal(close.outboundDelivered, false);
  assert.equal(close.failure.code, 'SERVICE_STATUS_PROTOCOL_PREMATURE_EOF');
  assert.deepEqual(types(left), [DONE]);
  assert.equal((await responder.delivery).ok, true);
});

test('simultaneous STOPs finish the accepted request frame, cancel admission and retain correlation/sticky evidence', async (t) => {
  const { left, right } = pair(t, { fragmentBytes: 4093 });
  const gate = gateWrites(left);
  t.after(() => gate.open());
  const requesterEvents = [];
  const responderEvents = [];
  const requester = transport(left, 'requester', (event) => { requesterEvents.push(event); });
  const responder = transport(right, 'responder', (event) => {
    responderEvents.push(event);
    if (event.type === DONE) responder.acknowledge();
  });
  request(requester, Buffer.alloc(100000, 0x79), 7n, INVOKE);
  await until(() => left.handoffs.length === 1);
  const leftStop = Buffer.from('F stop');
  const rightStop = Buffer.from('W stop');
  requester.stop(leftStop);
  responder.stop(rightStop);
  await until(() => gate.callbacks === 1 && gate.drains === 1 &&
    requesterEvents.some((event) => event.type === RESULT));
  const result = requesterEvents.find((event) => event.type === RESULT);
  assert.equal(result.requestId, 7n);
  assert.equal(result.canceled, true);
  assert.deepEqual(result.payload, EMPTY);
  assert.deepEqual(result.stop, rightStop);
  assert.deepEqual(requester.stopEvidence, leftStop);
  assert.deepEqual(responder.stopEvidence, rightStop);
  assert.equal(requester.outstandingRequestId, null);
  assert.equal(responderEvents.some((event) => event.type === INVOKE), false);
  assert.equal(left.handoffs.length, 1, 'STOP must not write over an unacknowledged frame');
  requester.done();
  gate.open();
  assert.equal((await requester.delivery).ok, true);
  assert.equal((await responder.delivery).ok, true);
  assert.deepEqual(types(left), [INVOKE, STOP, DONE]);
  assert.deepEqual(types(right), [STOP, RESULT, ACK]);
  assert.equal(left.handoffs[0].length, FRAME_BYTES);
  assert.equal(responderEvents.some((event) => event.type === INVOKE), false);
});

test('STOP queued while DONE is in flight follows the whole DONE, and ACK follows peer STOP observation', async (t) => {
  const { left, right } = pair(t, { fragmentBytes: 5 });
  const gate = gateWrites(left);
  t.after(() => gate.open());
  const events = [];
  const requester = transport(left, 'requester');
  const responder = transport(right, 'responder', (event) => {
    events.push(event);
    if (event.type === STOP) responder.acknowledge();
  });
  requester.done(Buffer.from('DONE payload'));
  await until(() => left.handoffs.length === 1);
  requester.stop(Buffer.from('late local STOP'));
  await until(() => gate.callbacks === 1 && gate.drains === 1 && events.length === 1);
  assert.deepEqual(events.map((event) => event.type), [DONE]);
  assert.equal(left.handoffs.length, 1);
  gate.open();
  assert.equal((await requester.delivery).ok, true);
  assert.equal((await responder.delivery).ok, true);
  assert.deepEqual(events.map((event) => event.type), [DONE, STOP]);
  assert.deepEqual(types(left), [DONE, STOP]);
  assert.deepEqual(types(right), [ACK]);
  assert.deepEqual(requester.stopEvidence, Buffer.from('late local STOP'));
});

test('immediate peer ACK racing a queued late STOP fails closed instead of dropping STOP or claiming delivery', async (t) => {
  const { left, right } = pair(t, { fragmentBytes: 5 });
  const gate = gateWrites(left);
  t.after(() => gate.open());
  const requester = transport(left, 'requester');
  const responder = transport(right, 'responder', (event) => {
    if (event.type === DONE) responder.acknowledge();
  });
  requester.done();
  await until(() => left.handoffs.length === 1);
  requester.stop(Buffer.from('late STOP crossing ACK'));
  await until(() => requester.evidence.protocolSettled && gate.callbacks === 1 && gate.drains === 1);
  assert.equal(requester.evidence.outboundDelivered, false);
  assert.equal(requester.evidence.failure, null);
  gate.open();
  const receipt = await requester.delivery;
  assert.equal(receipt.ok, false);
  assert.equal(receipt.protocolSettled, true);
  assert.equal(receipt.outboundDelivered, false);
  assert.equal(receipt.failure.code, 'SERVICE_STATUS_PROTOCOL_SETTLED');
  assert.deepEqual(types(left), [DONE]);
  assert.equal((await responder.delivery).ok, true);
});

test('STOP during an admitted result finishes its accepted frame and preserves the real result, not cancellation', async (t) => {
  const { left, right } = pair(t, { fragmentBytes: 4093 });
  const gate = gateWrites(right);
  t.after(() => gate.open());
  const payload = Buffer.alloc(100000, 0x62);
  const events = [];
  const requester = transport(left, 'requester', (event) => { events.push(event); });
  const responder = transport(right, 'responder', (event) => {
    if (event.type === INVOKE) responder.respond(event.requestId, payload);
    if (event.type === DONE) responder.acknowledge();
  });
  request(requester, Buffer.from('already admitted'), 11n, INVOKE);
  await until(() => right.handoffs.length === 1);
  const stop = Buffer.from('STOP crossing result');
  requester.stop(stop);
  await until(() => responder.stopEvidence !== null && gate.callbacks === 1 && gate.drains === 1);
  assert.deepEqual(responder.stopEvidence, stop);
  assert.equal(events.some((event) => event.type === RESULT), false);
  assert.equal(right.handoffs.length, 1);
  gate.open();
  await until(() => events.some((event) => event.type === RESULT));
  const result = events.find((event) => event.type === RESULT);
  assert.equal(result.requestId, 11n);
  assert.equal(result.canceled, false);
  assert.deepEqual(result.payload, payload);
  assert.deepEqual(result.stop, stop);
  requester.done();
  assert.equal((await requester.delivery).ok, true);
  assert.equal((await responder.delivery).ok, true);
  assert.deepEqual(types(left), [INVOKE, STOP, DONE]);
  assert.deepEqual(types(right), [RESULT, RESULT, ACK]);
  assert.equal(right.handoffs[0].length, FRAME_BYTES);
});

for (const callbackError of [false, true]) {
  for (const drainBeforeClose of [false, true]) {
    test(`ownership keeps actual callback across close: error=${callbackError}, drain before close=${drainBeforeClose}`, async (t) => {
      const { left } = pair(t);
      const gate = gateWrites(left);
      t.after(() => gate.open());
      const probe = ownershipProbe(left);
      const { endpoint, observation } = probe;
      assert.equal(Object.isFrozen(endpoint), true);
      assert.equal(Object.getOwnPropertyDescriptor(endpoint, 'ownershipSettled').writable, false);
      request(endpoint, Buffer.alloc(70000));
      await until(() => gate.callbacks === 1 && gate.drains === 1);
      if (drainBeforeClose) gate.drain();
      left.destroy();
      const close = await endpoint.closed;
      const receipt = await endpoint.delivery;
      assert.equal(close.closeObserved, true);
      assert.equal(receipt.failure.code, 'SERVICE_STATUS_TRANSPORT_CLOSED');
      assert.equal(close.failure, receipt.failure);
      assert.ok(close.pendingFrameBytes > 0, 'actual close is not callback retirement');
      for (let count = 0; count < 3; count += 1) {
        await turn();
        assert.equal(observation.settled, false);
        assert.ok(endpoint.evidence.pendingFrameBytes > 0);
        probe.guardsPresent();
      }
      if (!drainBeforeClose) {
        gate.drain(); // A real but late event cannot rewrite the terminal classification.
        await turn();
        assert.equal(observation.settled, false, 'drain cannot supply the callback');
        probe.guardsPresent();
      }
      const later = new Error('nextTick after held callback');
      gate.callback(callbackError ? new Error('held callback failed') : undefined);
      process.nextTick(() => {
        probe.guardsPresent();
        left.emit('error', later);
      });
      assert.equal(observation.settled, false, 'listener retirement remains deferred');
      probe.guardsPresent();
      await probe.retired(drainBeforeClose ? 'satisfied' : 'terminal-unavailable');
      assert.equal(endpoint.evidence.failure, receipt.failure);
      assert.equal(endpoint.evidence.outboundDelivered, false);
      assert.equal(left.handoffs.length, 1, 'terminal events never cause a second pull');
      assert.ok(left.callerErrors.includes(later));
      assert.ok(receipt.pendingFrameBytes > 0, 'delivery snapshot stays point-in-time');
      assert.ok(close.pendingFrameBytes > 0, 'close snapshot stays point-in-time');
    });
  }
}

for (const drainBeforeClose of [false, true]) {
  test(`callback complete and required drain ${drainBeforeClose ? 'observed' : 'unavailable'} at actual close`, async (t) => {
    const { left } = pair(t);
    const gate = gateWrites(left);
    t.after(() => gate.open());
    const probe = ownershipProbe(left);
    request(probe.endpoint, Buffer.alloc(70000));
    await until(() => gate.callbacks === 1 && gate.drains === 1);
    gate.callback();
    if (drainBeforeClose) gate.drain();
    left.destroy();
    const receipt = await probe.endpoint.delivery;
    assert.equal(receipt.ok, false, 'physical ownership settlement is not protocol success');
    assert.equal((await probe.endpoint.closed).closeObserved, true);
    await probe.retired(drainBeforeClose ? 'satisfied' : 'terminal-unavailable');
    assert.equal(probe.endpoint.evidence.failure, receipt.failure);
    assert.equal(left.handoffs.length, 1);
  });
}

// Controlled synchronous close-event injection on a real Duplex exercises
// reentrancy impossible to request through Node's deferred destroy callback.
// This is event-order coverage, not a native/kernel-close claim.
for (const returnsFalse of [false, true]) {
  for (const order of [
    ['callback', 'drain', 'close'],
    ['drain', 'callback', 'close'],
    ['callback', 'close', 'drain'],
    ['close', 'callback', 'drain'],
    ['close', 'drain', 'callback'],
    ['drain', 'close', 'callback'],
  ]) {
    test(`ownership waits write return: false=${returnsFalse}, ${order.join('/')}`, async (t) => {
      const { left } = pair(t);
      const probe = ownershipProbe(left);
      let returned = false;
      left.write = (bytes, callback) => {
        assert.equal(returned, false);
        left.handoffs.push(Buffer.from(bytes));
        for (const event of order) {
          if (event === 'callback') callback();
          else left.emit(event);
          assert.equal(probe.observation.settled, false);
          assert.ok(probe.endpoint.evidence.pendingFrameBytes > 0);
          probe.guardsPresent();
        }
        process.nextTick(() => {
          assert.equal(returned, true);
          probe.guardsPresent();
          left.emit('error', new Error('nextTick after synchronous close and return'));
        });
        returned = true;
        return !returnsFalse;
      };
      request(probe.endpoint, Buffer.alloc(70000));
      const close = await probe.endpoint.closed;
      assert.equal(returned, true);
      assert.equal(close.ok, false, 'close before write return cannot acknowledge delivery');
      assert.ok(close.pendingFrameBytes > 0);
      assert.equal((await probe.endpoint.delivery).failure, close.failure);
      const drainMissingAtClose = returnsFalse && order.indexOf('drain') > order.indexOf('close');
      await probe.retired(drainMissingAtClose ? 'terminal-unavailable' : 'satisfied');
      assert.equal(probe.endpoint.evidence.failure, close.failure);
      assert.equal(left.handoffs.length, 1);
    });
  }
}

for (const returnsFalse of [false, true]) {
  test(`close then late drain inside write cannot retire missing callback: false=${returnsFalse}`, async (t) => {
    const { left } = pair(t);
    const probe = ownershipProbe(left);
    let release;
    left.write = (bytes, callback) => {
      left.handoffs.push(Buffer.from(bytes));
      release = callback;
      left.emit('close');
      left.emit('drain'); // Before return, but AFTER the terminal observation.
      probe.guardsPresent();
      return !returnsFalse;
    };
    request(probe.endpoint, Buffer.alloc(70000));
    const close = await probe.endpoint.closed;
    assert.equal((await probe.endpoint.delivery).failure, close.failure);
    for (let count = 0; count < 3; count += 1) {
      await turn();
      assert.equal(probe.observation.settled, false);
      assert.ok(probe.endpoint.evidence.pendingFrameBytes > 0);
      probe.guardsPresent();
    }
    release();
    await probe.retired(returnsFalse ? 'terminal-unavailable' : 'satisfied');
    assert.equal(left.handoffs.length, 1);
  });
}

for (const callbackBeforeThrow of ['none', 'success', 'error']) {
  test(`invoked throw with callback=${callbackBeforeThrow} keeps actual obligations separate`, async (t) => {
    const { left } = pair(t);
    const probe = ownershipProbe(left);
    const thrown = new Error('invocation threw');
    const callbackFailure = new Error('callback failed before throw');
    const primary = callbackBeforeThrow === 'error' ? callbackFailure : thrown;
    let release;
    left.write = (bytes, callback) => {
      left.handoffs.push(Buffer.from(bytes));
      release = callback;
      if (callbackBeforeThrow !== 'none') {
        callback(callbackBeforeThrow === 'error' ? callbackFailure : undefined);
      }
      throw thrown;
    };
    request(probe.endpoint, Buffer.alloc(70000));
    const receipt = await probe.endpoint.delivery;
    assert.equal(receipt.failure, primary, 'actual first failure remains prompt');
    assert.equal(probe.observation.settled, false);
    left.destroy();
    assert.equal((await probe.endpoint.closed).failure, primary);
    if (callbackBeforeThrow === 'none') {
      for (let count = 0; count < 3; count += 1) {
        await turn();
        assert.equal(probe.observation.settled, false);
        assert.ok(probe.endpoint.evidence.pendingFrameBytes > 0);
        probe.guardsPresent();
      }
      release(new Error('actual callback after throw and close'));
      process.nextTick(() => {
        probe.guardsPresent();
        left.emit('error', new Error('nextTick after retained callback'));
      });
    }
    await probe.retired(); // Throw supplied no false return requiring a drain.
    assert.equal(probe.endpoint.evidence.failure, primary);
    assert.equal(left.handoffs.length, 1);
  });
}

for (const callbackBeforeThrow of [false, true]) {
  test(`synchronous close before invocation throws still waits obligations: callback=${callbackBeforeThrow}`, async (t) => {
    const { left } = pair(t);
    const probe = ownershipProbe(left);
    let release;
    left.write = (bytes, callback) => {
      left.handoffs.push(Buffer.from(bytes));
      release = callback;
      if (callbackBeforeThrow) callback();
      left.emit('close');
      assert.equal(probe.observation.settled, false);
      assert.ok(probe.endpoint.evidence.pendingFrameBytes > 0);
      probe.guardsPresent();
      process.nextTick(() => {
        probe.guardsPresent();
        left.emit('error', new Error('nextTick after close-before-throw'));
      });
      throw new Error('throw after actual close observation');
    };
    request(probe.endpoint, Buffer.alloc(70000));
    const close = await probe.endpoint.closed;
    assert.equal(close.failure.code, 'SERVICE_STATUS_TRANSPORT_CLOSED');
    assert.equal((await probe.endpoint.delivery).failure, close.failure);
    if (!callbackBeforeThrow) {
      await turn();
      await turn();
      assert.equal(probe.observation.settled, false);
      probe.guardsPresent();
      release();
    }
    await probe.retired();
    assert.equal(probe.endpoint.evidence.failure, close.failure, 'first close failure wins over throw');
    assert.equal(left.handoffs.length, 1);
  });
}

test('a frame skipped before write invocation owes no fabricated callback', async (t) => {
  const { left } = pair(t);
  const probe = ownershipProbe(left);
  await turn(); // Allow initial read inspection before controlling the write precondition.
  Object.defineProperty(left, 'writableEnded', { configurable: true, value: true });
  t.after(() => { delete left.writableEnded; });
  request(probe.endpoint, Buffer.alloc(70000));
  const receipt = await probe.endpoint.delivery;
  assert.equal(receipt.failure.code, 'SERVICE_STATUS_TRANSPORT_CLOSED');
  assert.equal(left.handoffs.length, 0, 'write was actually skipped');
  assert.equal(probe.observation.settled, false, 'failure is not actual close');
  delete left.writableEnded;
  left.destroy();
  assert.equal((await probe.endpoint.closed).failure, receipt.failure);
  await probe.retired();
});

for (const ownership of ['owned', 'borrowed']) {
  test(`${ownership} disposal preserves pending callback custody and close policy`, async (t) => {
    const { left } = pair(t);
    const gate = gateWrites(left);
    t.after(() => gate.open());
    const probe = ownershipProbe(left, 'requester', () => {}, ownership);
    request(probe.endpoint, Buffer.alloc(70000));
    await until(() => gate.callbacks === 1 && gate.drains === 1);
    probe.endpoint.dispose();
    probe.endpoint.dispose();
    const receipt = await probe.endpoint.delivery;
    assert.equal(receipt.failure.code, 'SERVICE_STATUS_TRANSPORT_DISPOSED');
    if (ownership === 'owned') {
      assert.equal((await probe.endpoint.closed).failure, receipt.failure);
      assert.equal(left.destroyCalls, 1);
    } else {
      assert.equal(left.destroyCalls, 0);
      assert.equal(left.destroyed, false);
      assert.equal(left.writableEnded, false);
    }
    for (let count = 0; count < 3; count += 1) {
      await turn();
      assert.equal(probe.observation.settled, false);
      assert.ok(probe.endpoint.evidence.pendingFrameBytes > 0);
      probe.guardsPresent();
    }
    gate.callback();
    if (ownership === 'borrowed') {
      gate.drain();
      await until(() => probe.endpoint.evidence.pendingFrameBytes === 0);
      assert.equal(probe.observation.settled, false, 'callback/drain still do not supply close');
      assert.equal(probe.endpoint.evidence.closeObserved, false);
      probe.guardsPresent();
      left.destroy();
      await probe.endpoint.closed;
    }
    await probe.retired(ownership === 'owned' ? 'terminal-unavailable' : 'satisfied');
    assert.equal(left.destroyCalls, 1);
    assert.equal(left.handoffs.length, 1);
    assert.equal(probe.endpoint.evidence.failure, receipt.failure);
  });
}

for (const action of ['failure', 'borrowed disposal', 'owned disposal']) {
  test(`${action} without actual close leaves ownership pending`, async (t) => {
    const { left } = pair(t);
    const destroy = left.destroy;
    let destroyRequests = 0;
    if (action === 'owned disposal') {
      left.destroy = () => { destroyRequests += 1; return left; };
      t.after(() => { left.destroy = destroy; left.destroy(); });
    }
    const probe = ownershipProbe(left, 'requester', () => {},
      action === 'owned disposal' ? 'owned' : 'borrowed');
    let closed = false;
    probe.endpoint.closed.then(() => { closed = true; });
    const primary = new Error('failure without actual close');
    if (action === 'failure') left.emit('error', primary);
    else { probe.endpoint.dispose(); probe.endpoint.dispose(); }
    const receipt = await probe.endpoint.delivery;
    if (action === 'failure') assert.equal(receipt.failure, primary);
    else assert.equal(receipt.failure.code, 'SERVICE_STATUS_TRANSPORT_DISPOSED');
    for (let count = 0; count < 3; count += 1) {
      await turn();
      assert.equal(probe.observation.settled, false);
      assert.equal(closed, false);
      probe.guardsPresent();
    }
    assert.equal(left.destroyed, false);
    assert.equal(left.writableEnded, false);
    assert.equal(left.destroyCalls, 0);
    assert.equal(destroyRequests, action === 'owned disposal' ? 1 : 0);
    left.destroy = destroy;
    left.destroy(); // Explicit harness release, not an inferred terminal event.
    assert.equal((await probe.endpoint.closed).failure, receipt.failure);
    await probe.retired();
  });
}

for (const immediateClose of [false, true]) {
  test(`successful delivery remains independent of ownership: immediate acknowledged close=${immediateClose}`, async (t) => {
    const { left, right } = pair(t);
    const gate = gateWrites(right);
    t.after(() => gate.open());
    if (immediateClose) {
      right._destroy = (error, callback) => { right.destroyCalls += 1; callback(error); };
    }
    const requesterProbe = ownershipProbe(left);
    const responderProbe = ownershipProbe(right, 'responder', (event) => {
      if (event.type === DONE) responderProbe.endpoint.acknowledge();
    });
    requesterProbe.endpoint.done();
    await until(() => requesterProbe.endpoint.evidence.protocolSettled &&
      gate.callbacks === 1 && gate.drains === 1);
    gate.callback();
    gate.drain();
    if (immediateClose) right.destroy();
    const receipt = await responderProbe.endpoint.delivery;
    assert.equal(receipt.ok, true);
    assert.equal((await requesterProbe.endpoint.delivery).ok, true);
    assert.equal(requesterProbe.observation.settled, false);
    requesterProbe.guardsPresent();
    if (!immediateClose) {
      assert.equal(responderProbe.observation.settled, false);
      assert.equal(receipt.closeObserved, false);
      responderProbe.guardsPresent();
      right.destroy();
    }
    assert.equal((await responderProbe.endpoint.closed).ok, true);
    await responderProbe.retired();
    assert.equal(requesterProbe.observation.settled, false, 'peer close does not close this Duplex');
    left.destroy();
    assert.equal((await requesterProbe.endpoint.closed).ok, true);
    await requesterProbe.retired();
    assert.equal((await responderProbe.endpoint.delivery), receipt, 'old promise remains a fixed snapshot');
  });
}
