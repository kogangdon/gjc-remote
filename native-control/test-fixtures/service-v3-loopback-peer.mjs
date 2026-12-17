import assert from "node:assert/strict";
import { once } from "node:events";
import { WebSocket } from "ws";

// One registration per process. No daemon, configuration reader or reconnect path.
const watchdog = setTimeout(() => process.exit(1), 15_000);
const orphaned = () => process.exit(1);
process.once("disconnect", orphaned);
const [{ port, hostId, token }] = await once(process, "message");
assert.ok(Number.isInteger(port) && port > 0 && port <= 65535);
const socket = new WebSocket(`ws://127.0.0.1:${port}`, {
  followRedirects: false,
  perMessageDeflate: false,
  maxPayload: 4096,
});
let localPort;
let replied = false;
let registration;
socket.once("upgrade", (response) => {
  localPort = response.socket.localPort;
});
socket.once("open", () => {
  socket.send(JSON.stringify({ type: "register", hostId, token }));
});
socket.on("message", (bytes, binary) => {
  assert.equal(binary, false);
  const frame = JSON.parse(bytes.toString());
  if (!registration) {
    registration = frame;
    process.send({ pid: process.pid, localPort, registration });
    return;
  }
  assert.equal(registration.type, "register_ok");
  assert.equal(replied, false);
  assert.deepEqual(frame, { type: "ping" });
  socket.send(JSON.stringify({ type: "pong" }));
  replied = true;
});
const [code] = await once(socket, "close");
assert.equal(code, replied ? 1001 : 1008);
assert.equal(registration.type, replied ? "register_ok" : "register_denied");
clearTimeout(watchdog);
process.off("disconnect", orphaned);
process.disconnect();
