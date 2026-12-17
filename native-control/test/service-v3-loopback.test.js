import assert from "node:assert/strict";
import { fork } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

// Run this file alone with an empty disposable HOME/XDG tree and env -i.
// Disable optional native ws dependencies before loading the registry, including
// when this file is discovered by the ordinary test runner.
const wsEnv = { WS_NO_BUFFER_UTIL: "1", WS_NO_UTF_8_VALIDATE: "1" };
Object.assign(process.env, wsEnv);
const { HostRegistry } = await import("../../bot/src/host-registry.js");
const peer = new URL("../test-fixtures/service-v3-loopback-peer.mjs", import.meta.url);
const hostId = "loopback-fixture";

async function bounded(promise, ms, operation) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(`${operation} timed out`)), ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

async function withPeer(registry, env, token, check) {
  // A refused socket may already be closed by the time IPC delivers the report.
  const connection = once(registry.wss, "connection").then(([socket, request]) => ({
    socket,
    address: request.socket.remoteAddress,
    port: request.socket.remotePort,
  }));
  const child = fork(peer, [], {
    cwd: env.HOME,
    env,
    execArgv: [],
    stdio: ["ignore", "ignore", "inherit", "ipc"],
  });
  const closed = once(child, "close");
  try {
    const response = once(child, "message");
    child.send({ port: registry.wss.address().port, hostId, token });
    const [{ socket, address, port }, [report]] = await bounded(Promise.race([
      Promise.all([connection, response]),
      closed.then(() => assert.fail("peer exited before registration response")),
    ]), 6000, "registration");
    assert.equal(report.pid, child.pid);
    assert.equal(address, "127.0.0.1");
    assert.ok(port > 0);
    assert.equal(port, report.localPort);
    await check(socket, report.registration);
    assert.deepEqual(await bounded(closed, 3000, "peer exit"), [0, null]);
    assert.equal(child.connected, false);
  } finally {
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
    await bounded(closed, 3000, "peer retirement");
  }
}

test("offline transport only: loopback registration, refusal and heartbeat", async () => {
  const root = mkdtempSync(join(tmpdir(), "gjc-loopback-"));
  try {
    const env = { ...wsEnv };
    for (const key of ["HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "TMPDIR"]) {
      env[key] = join(root, key);
      mkdirSync(env[key], { mode: 0o700 });
    }
    const challenge = randomUUID();
    const errors = [];
    let tick;
    const registry = new HostRegistry({
      port: 0,
      loopbackOnly: true,
      tokensByHostId: new Map([[hostId, challenge]]),
      onError: (error) => errors.push(error),
      // Drive just the interval; the registry owns the real PONG deadline.
      timers: {
        setInterval(callback) { tick = callback; return callback; },
        clearInterval() { tick = undefined; },
        setTimeout,
        clearTimeout,
      },
    });
    try {
      await bounded(once(registry.wss, "listening"), 3000, "listen");
      const { address, port } = registry.wss.address();
      assert.equal(address, "127.0.0.1");
      assert.ok(port > 0);
      const wrong = challenge.replace(/^./, (c) => c === "0" ? "1" : "0");
      await withPeer(registry, env, wrong, async (socket, frame) => {
        assert.deepEqual(frame, { type: "register_denied", reason: "bad token" });
        assert.equal(registry.connections.size, 0);
        assert.equal(registry.heartbeatStates.has(socket), false);
      });
      await withPeer(registry, env, challenge, async (socket, frame) => {
        assert.deepEqual(frame, { type: "register_ok", protocolVersion: 1, capabilities: [] });
        assert.equal(registry.connections.get(hostId), socket);
        const state = registry.heartbeatStates.get(socket);
        assert.equal(state.hostId, hostId);
        const pong = once(socket, "message");
        tick();
        assert.ok(state.timeout);
        const [bytes, binary] = await bounded(pong, 3000, "heartbeat");
        assert.equal(binary, false);
        assert.deepEqual(JSON.parse(bytes.toString()), { type: "pong" });
        assert.equal(state.timeout, undefined);
        assert.equal(registry.connections.get(hostId), socket);
        await bounded(registry.close(), 3000, "graceful shutdown");
      });
    } finally {
      for (const socket of registry.wss.clients) socket.terminate();
      await bounded(registry.close(), 3000, "listener retirement");
    }
    assert.equal(registry.wss.address(), null);
    assert.equal(registry.wss.clients.size, 0);
    assert.equal(registry.connections.size, 0);
    assert.equal(registry.heartbeatStates.size, 0);
    assert.equal(tick, undefined);
    assert.deepEqual(errors, []);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
