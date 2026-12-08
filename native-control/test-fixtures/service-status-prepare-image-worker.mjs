import assert from 'node:assert/strict';
import { closeSync, constants, fstatSync, openSync, readSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { isMainThread, parentPort, workerData } from 'node:worker_threads';

// TEST ONLY: the seed owns a real inert tempfile, not a native sealed image.
// No selected bytes are loaded or executed. Real native seal/launch has separate
// coverage; all ownership assertions below run before this Worker can exit.
assert.equal(isMainThread, false);
const { root, scenario } = workerData;
const expectedBytes = Buffer.from(workerData.hostBytes);
const expectedCode = {
  exact: null,
  altered: 'PRIVATE_NATIVE_PRODUCT_MISMATCH',
  'late-aborted': 'PRIVATE_NATIVE_ABORTED',
  'source-close-uncertain': 'PRIVATE_NATIVE_CLEANUP_FAILED',
}[scenario];
assert.notEqual(expectedCode, undefined);
const mock = await import(pathToFileURL(join(root, 'src/numeric-fs-mock.mjs')).href);
const { prepareInstalledStatusHostImageInternal } = await import(pathToFileURL(join(root, 'src/service-status-native-provenance.js')).href);
mock.faults.reuseProducts = true;
if (scenario === 'source-close-uncertain') {
  // Metadata closes are attempts 1..3; attempt 4 retires the host source.
  // The real fd closes and is reused before this simulated EINTR is returned.
  mock.faults.closeAt = 4;
  mock.faults.eintr = true;
}

let imageOwner;
let imageFd = -1;
let originalImageFd = -1;
let imageStart = 0;
let seedCalls = 0;
let descriptorCalls = 0;
let imageCloseCalls = 0;
let checkpointCalls = 0;
let lateRejected = false;
let sourceOwnersClosed = 0;
const seed = Object.freeze({
  createSealedFile(sourceFd, size, profile) {
    seedCalls += 1;
    assert.equal(seedCalls, 1);
    assert.equal(this, seed);
    assert.equal(mock.ownership.length, 5);
    assert.equal(sourceFd, mock.ownership[4].fd);
    assert.equal(size, expectedBytes.length);
    assert.equal(profile, 'command-host');
    assert.equal(fstatSync(sourceFd).size, size);
    const bytes = Buffer.alloc(size);
    assert.equal(readSync(sourceFd, bytes, 0, size, 0), size);
    assert.deepEqual(bytes, expectedBytes);
    if (scenario === 'altered') bytes[0] ^= 1;
    const path = join(root, 'inert-mocked-status-host-image');
    writeFileSync(path, bytes);
    imageFd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    originalImageFd = imageFd;
    imageStart = mock.events.length;
    assert.equal(fstatSync(imageFd).size, expectedBytes.length);
    imageOwner = Object.freeze({
      descriptor() {
        descriptorCalls += 1;
        assert.equal(this, imageOwner);
        assert.equal(imageCloseCalls, 0);
        return imageFd;
      },
      close() {
        imageCloseCalls += 1;
        assert.equal(imageCloseCalls, 1);
        assert.equal(this, imageOwner);
        closeSync(imageFd);
        imageFd = -1;
        return Object.freeze({ explicitlyClosed: true, closeErrno: 0 });
      },
    });
    return imageOwner;
  },
});
const budget = Object.freeze({
  checkpoint() {
    checkpointCalls += 1;
    const sources = mock.ownership.slice(3);
    const admitted = !(scenario === 'late-aborted' && sources.length === 2 && sources.every((owner) => owner.closedBeforeReuse));
    if (!admitted) lateRejected = true;
    return Object.freeze({ admitted });
  },
});

try {
  let returned;
  let failure;
  try { returned = await prepareInstalledStatusHostImageInternal(seed, budget); }
  catch (error) { failure = error; }
  if (expectedCode === null) {
    assert.equal(failure, undefined);
    assert.strictEqual(returned, imageOwner, 'transfer the actual owner, not a borrowed fd or reconstructed facade');
    assert.equal(typeof returned.descriptor, 'function');
    assert.equal(typeof returned.close, 'function');
    assert.equal(imageCloseCalls, 0, 'a successfully transferred image must remain live');
    const fd = returned.descriptor();
    assert.equal(fd, originalImageFd);
    assert.equal(fstatSync(fd).size, expectedBytes.length);
    const actual = Buffer.alloc(expectedBytes.length);
    assert.equal(readSync(fd, actual, 0, actual.length, null), actual.length);
    assert.deepEqual(actual, expectedBytes);
    assert.equal(readSync(fd, Buffer.alloc(1), 0, 1, null), 0);
    assert.deepEqual(returned.close(), { explicitlyClosed: true, closeErrno: 0 });
  } else {
    assert.equal(returned, undefined);
    assert.ok(failure);
    assert.equal(failure.code, expectedCode);
    assert.equal(failure.message, expectedCode);
    assert.equal(failure.operation, 'verify_installed_service_status_native');
    assert.equal(failure.writes, 0);
    const cleanup = scenario === 'source-close-uncertain'
      ? [{ code: 'PRIVATE_NATIVE_CLOSE_UNCERTAIN', acquisition: 4 }] : [];
    assert.deepEqual(failure.cleanup, cleanup);
    assert.equal(failure.cleanupUncertain, cleanup.length !== 0);
    assert.equal(Object.isFrozen(failure.cleanup), true);
    assert.ok(failure.cleanup.every(Object.isFrozen));
    assert.deepEqual(failure.imageClose, { attempted: true, explicitlyClosed: true, closeErrno: 0 });
    assert.equal(Object.isFrozen(failure.imageClose), true);
    assert.equal(/sensitive|never-disclose|EINTR|EIO/.test(JSON.stringify(failure)), false);
  }
  assert.equal(seedCalls, 1);
  assert.ok(descriptorCalls >= 1);
  assert.ok(checkpointCalls > 0);
  assert.equal(lateRejected, scenario === 'late-aborted');
  const imageReads = mock.events.slice(imageStart).filter((event) => event.kind === 'read' && event.fd === originalImageFd);
  assert.deepEqual(imageReads.map(({ length, position }) => ({ length, position })), [
    { length: expectedBytes.length, position: 0 }, { length: 1, position: expectedBytes.length },
  ]);
  assert.equal(imageCloseCalls, 1);
  assert.throws(() => fstatSync(originalImageFd), { code: 'EBADF' });
  assert.deepEqual(mock.ownership.map((owner) => owner.path), [
    'release-keys/service-status-native-policy.json', 'build/Release/service-status-native.manifest.json',
    'build/Release/service-status-native.manifest.json.sig', 'build/Release/service-status-bridge.node',
    'build/Release/service-status-host',
  ].map((path) => pathToFileURL(join(root, path)).href));
  assert.deepEqual(mock.closures.map((attempt) => attempt.acquisition), [2, 1, 0, 4, 3]);
  assert.ok(mock.ownership.every((owner) => owner.closeAttempts === 1 && owner.closedBeforeReuse));
  assert.ok(mock.closures.every((attempt) => attempt.closedBeforeReuse));
  const sources = mock.ownership.slice(3);
  sourceOwnersClosed = sources.filter((owner) => owner.closedBeforeReuse).length;
  // Both source numbers now name sentinels. Check lifetime-specific closure
  // before reuse, then prove no duplicate cleanup closed either replacement.
  assert.deepEqual(mock.replacements, sources.slice().reverse().map((owner) => owner.fd));
  for (const fd of mock.replacements) {
    assert.equal(fstatSync(fd).size, expectedBytes.length);
    const actual = Buffer.alloc(expectedBytes.length);
    assert.equal(readSync(fd, actual, 0, actual.length, 0), actual.length);
    assert.deepEqual(actual, expectedBytes);
  }
} finally {
  for (const fd of new Set([...mock.replacements, ...(imageFd >= 0 ? [imageFd] : [])])) {
    try { closeSync(fd); } catch (error) { if (error.code !== 'EBADF') throw error; }
  }
}
parentPort.postMessage({ scenario, sourceOwnersClosed, imageCloseCalls });
