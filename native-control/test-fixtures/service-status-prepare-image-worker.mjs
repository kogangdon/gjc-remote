import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  chmodSync, closeSync, constants, fstatSync, openSync, readFileSync, readSync,
  symlinkSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { isMainThread, parentPort, workerData } from 'node:worker_threads';

// TEST ONLY: the seed owns inert tempfiles, NOT native sealed images. Real
// signatures are verified, but no selected product is loaded or executed. All
// lifetime/once-only assertions run before this Worker can exit.
assert.equal(isMainThread, false);
const { root, scenario, commitments } = workerData;
const kinds = ['host', 'bridge', 'canonicalAddon'];
const bytes = Object.fromEntries(kinds.map((kind) => [kind, Buffer.from(workerData[`${kind}Bytes`]) ]));
const hash = (value) => createHash('sha256').update(value).digest('hex');
const expectedCodes = {
  exact: null, 'input-mutated': null, 'invalid-input': null,
  'altered-host': 'PRODUCT_MISMATCH', 'altered-bridge': 'PRODUCT_MISMATCH',
  'altered-canonicalAddon': 'PRODUCT_MISMATCH', 'seals-bridge': 'IMAGE_METADATA',
  'mode-canonicalAddon': 'IMAGE_METADATA', 'descriptor-bridge': 'INVALID',
  'second-seal-throws': 'INVALID', 'third-seal-throws': 'INVALID', 'partial-close-uncertain': 'INVALID',
  'abort-after-host': 'ABORTED', 'abort-after-bridge': 'ABORTED', 'abort-after-canonicalAddon': 'ABORTED',
  'late-aborted': 'ABORTED', 'late-source-acquisition': 'ABORTED', 'source-close-uncertain': 'CLEANUP_FAILED',
  'image-close-uncertain': null, 'image-close-unknown-errno': null, 'image-close-zero-errno': null,
  'image-close-throws': null, 'reentrant-close': null,
  'private-policy-mismatch': 'POLICY_MISMATCH', 'canonical-policy-mismatch': 'POLICY_MISMATCH',
  'canonical-policy-raw-mismatch': 'POLICY_MISMATCH',
  'inventory-host-mismatch': 'PRODUCT_MISMATCH', 'inventory-bridge-mismatch': 'PRODUCT_MISMATCH',
  'inventory-canonicalAddon-mismatch': 'PRODUCT_MISMATCH',
  'private-signature-invalid': 'SIGNATURE', 'canonical-signature-invalid': 'CANONICAL_PROVENANCE',
  'private-signature-purpose': 'SCOPE', 'canonical-signature-purpose': 'CANONICAL_PROVENANCE',
  'canonical-signature-wrong-contract': 'CANONICAL_PROVENANCE',
  'selected-policy-absent': 'OPEN_FAILED',
  'canonical-policy-untrusted': 'CANONICAL_PROVENANCE', 'canonical-policy-close-uncertain': 'CANONICAL_PROVENANCE',
  'canonical-policy-open-unavailable': 'CANONICAL_PROVENANCE', 'signed-addon-mismatch': 'PRODUCT_MISMATCH',
  'missing-canonical-addon': 'OPEN_FAILED', 'canonical-addon-symlink': 'OPEN_FAILED',
  'canonical-metadata-open-failure': 'OPEN_FAILED',
};
assert.ok(Object.hasOwn(expectedCodes, scenario));
const mock = await import(pathToFileURL(join(root, 'src/numeric-fs-mock.mjs')).href);
const { prepareInstalledStatusImageSetInternal: prepare } = await import(pathToFileURL(join(root, 'src/service-status-native-provenance.js')).href);
const { serviceStatusNativePolicyBinding } = await import(pathToFileURL(join(root, 'src/service-status-native-policy-binding.js')).href);
const controller = serviceStatusNativePolicyBinding === 'g004-controller';
if (controller && scenario === 'signed-addon-mismatch') expectedCodes[scenario] = 'CANONICAL_PROVENANCE';
const verifierMock = ['canonical-policy-close-uncertain', 'canonical-policy-open-unavailable'].includes(scenario)
  ? await import(pathToFileURL(join(root, 'src/canonical-fs-mock.mjs')).href) : null;
const productPaths = {
  host: 'build/Release/service-status-host', bridge: 'build/Release/service-status-bridge.node',
  canonicalAddon: 'build/Release/native_control.node',
};
const isProduct = (owner) => Object.values(productPaths).some((path) => owner.path.endsWith(`/${path}`));
mock.faults.reuseProducts = true;
if (scenario === 'source-close-uncertain') {
  // Three private metadata closes precede canonical-addon source retirement.
  mock.faults.closeAt = 4;
  mock.faults.eintr = true;
}
if (scenario === 'late-source-acquisition') mock.faults.holdFirst = true;
if (scenario === 'canonical-metadata-open-failure') mock.faults.openAt = 7;
if (scenario === 'private-policy-mismatch') commitments.privatePolicy.sha256 = '0'.repeat(64);
if (scenario === 'canonical-policy-mismatch') commitments.canonicalPolicy.sha256 = '0'.repeat(64);
for (const kind of kinds) {
  if (scenario === `inventory-${kind}-mismatch`) commitments[kind].sha256 = '0'.repeat(64);
}
const canonicalPolicyPath = join(root, controller ? 'controller-keys/canonical-policy.json' : 'release-keys/trusted.json');
if (scenario === 'canonical-policy-raw-mismatch') {
  const original = readFileSync(canonicalPolicyPath);
  const changed = Buffer.concat([original, Buffer.from(' ')]);
  assert.deepEqual(JSON.parse(changed), JSON.parse(original), 'the key set is unchanged but its raw commitment is not');
  writeFileSync(canonicalPolicyPath, changed);
}
if (scenario === 'canonical-policy-untrusted') {
  const policy = JSON.parse(readFileSync(canonicalPolicyPath));
  policy.keys[0].keyId = 'different-canonical-purpose-key';
  const changed = Buffer.from(JSON.stringify(policy));
  writeFileSync(canonicalPolicyPath, changed);
  commitments.canonicalPolicy = { byteLength: changed.length, sha256: hash(changed) };
}
for (const [name, path] of [
  ['private-signature-invalid', `${controller ? 'controller-metadata' : 'build/Release'}/service-status-native.manifest.json.sig`],
  ['canonical-signature-invalid', `${controller ? 'controller-metadata' : 'build/Release'}/native-control.manifest.json.sig`],
]) {
  if (scenario !== name) continue;
  const signature = JSON.parse(readFileSync(join(root, path)));
  signature.signature = (signature.signature[0] === 'A' ? 'B' : 'A') + signature.signature.slice(1);
  writeFileSync(join(root, path), JSON.stringify(signature, Object.keys(signature).sort()));
}
for (const [name, basename] of [
  ['private-signature-purpose', 'service-status-native.manifest.json.sig'],
  ['canonical-signature-purpose', 'native-control.manifest.json.sig'],
]) {
  if (scenario !== name) continue;
  const path = join(root, controller ? 'controller-metadata' : 'build/Release', basename);
  const signature = JSON.parse(readFileSync(path));
  signature.purpose = 'gjc.deployment.application/v1';
  writeFileSync(path, JSON.stringify(signature, Object.keys(signature).sort()));
}
if (scenario === 'signed-addon-mismatch') {
  const changed = Buffer.from(bytes.canonicalAddon);
  changed[0] ^= 1;
  writeFileSync(join(root, productPaths.canonicalAddon), changed);
  commitments.canonicalAddon = { byteLength: changed.length, sha256: hash(changed) };
}
if (scenario === 'missing-canonical-addon' || scenario === 'canonical-addon-symlink') {
  unlinkSync(join(root, productPaths.canonicalAddon));
  if (scenario === 'canonical-addon-symlink') symlinkSync(join(root, productPaths.bridge), join(root, productPaths.canonicalAddon));
}

const records = [];
const closeOrder = [];
const replacements = [];
let seedCalls = 0;
let checkpointCalls = 0;
let aborted = false;
let returnedSet = null;
const seed = Object.freeze({
  createSealedFile(sourceFd, size, profile) {
    assert.equal(this, seed);
    const kind = kinds[seedCalls++];
    assert.ok(kind);
    assert.equal(arguments.length, kind === 'host' ? 3 : 2);
    assert.equal(profile, kind === 'host' ? 'command-host' : undefined);
    assert.equal(size, bytes[kind].length);
    const source = mock.ownership.find((owner) => owner.path.endsWith(`/${productPaths[kind]}`));
    assert.equal(sourceFd, source.fd);
    assert.equal(source.closeAttempts, 0, 'sources remain owned until all final images are measured');
    assert.equal(fstatSync(sourceFd).size, size);
    const copied = Buffer.alloc(size);
    assert.equal(readSync(sourceFd, copied, 0, size, 0), size);
    assert.deepEqual(copied, bytes[kind]);
    if ((kind === 'bridge' && ['second-seal-throws', 'partial-close-uncertain'].includes(scenario)) ||
        (kind === 'canonicalAddon' && scenario === 'third-seal-throws')) throw new Error('sensitive seal /never-disclose');
    if (scenario === `altered-${kind}`) copied[0] ^= 1;
    const path = join(root, `inert-mocked-${kind}-image`);
    writeFileSync(path, copied);
    chmodSync(path, kind === 'host' || scenario === `mode-${kind}` ? 0o511 : 0o500);
    const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const record = { kind, fd, originalFd: fd, start: mock.events.length, descriptorCalls: 0, closeCalls: 0, closedBeforeReuse: false, closeEvidenceReturned: false };
    records.push(record);
    return Object.freeze({
      byteLength: size,
      seals: scenario === `seals-${kind}` ? 0x0f : 0x3f,
      descriptor() {
        record.descriptorCalls += 1;
        assert.equal(record.closeCalls, 0);
        if (scenario === `descriptor-${kind}`) throw new Error('sensitive descriptor /never-disclose');
        return record.fd;
      },
      close() {
        record.closeCalls += 1;
        assert.equal(record.closeCalls, 1, 'consume native ownership before any fallible close');
        closeOrder.push(kind);
        const ownedFd = record.fd;
        record.fd = -1;
        closeSync(ownedFd);
        assert.throws(() => fstatSync(ownedFd), { code: 'EBADF' });
        record.closedBeforeReuse = true;
        if ((kind === 'bridge' && ['image-close-uncertain', 'image-close-unknown-errno', 'image-close-zero-errno', 'image-close-throws'].includes(scenario)) ||
            (kind === 'host' && scenario === 'partial-close-uncertain')) {
          const replacement = openSync(join(root, productPaths.host), constants.O_RDONLY);
          replacements.push(replacement);
          // Metadata retirement can leave lower free slots. Track the actual
          // sentinel fd; allocation need not reuse the image's numeric slot.
          if (scenario === 'image-close-throws') throw new Error('sensitive close /never-disclose');
          record.closeEvidenceReturned = true;
          const closeErrno = scenario === 'image-close-unknown-errno' ? 123456789
            : scenario === 'image-close-zero-errno' ? 0 : 4;
          return Object.freeze({ explicitlyClosed: false, closeErrno });
        }
        if (kind === 'bridge' && scenario === 'reentrant-close') returnedSet.close();
        record.closeEvidenceReturned = true;
        return Object.freeze({ explicitlyClosed: true, closeErrno: 0 });
      },
    });
  },
});
const budget = Object.freeze({
  observeFinalClock() { assert.fail('image preparation must not create a final-clock observation'); },
  checkpoint() {
    checkpointCalls += 1;
    if (scenario === 'input-mutated' && checkpointCalls === 3) commitments.host.sha256 = '0'.repeat(64);
    if (records.some((record) => scenario === `abort-after-${record.kind}` && record.descriptorCalls === 0)) aborted = true;
    const sources = mock.ownership.filter(isProduct);
    if (scenario === 'late-aborted' && sources.length === 3 && sources.every((owner) => owner.closedBeforeReuse)) aborted = true;
    return Object.freeze({ admitted: !aborted });
  },
});
const codeIs = (reason) => (error) => error.code === `PRIVATE_NATIVE_${reason}` && error.message === error.code;

try {
  if (scenario === 'invalid-input') {
    for (const args of [[], [seed], [seed, budget], [seed, budget, commitments, undefined]]) {
      await assert.rejects(prepare(...args), codeIs('ARGUMENTS'));
    }
    const accessor = { ...commitments };
    Object.defineProperty(accessor, 'host', { enumerable: true, get() { assert.fail('commitment accessor was evaluated'); } });
    const proxy = new Proxy(commitments, { ownKeys() { assert.fail('commitment proxy was inspected'); } });
    const invalidInputs = [
      [null, 'INVALID'], [{ ...commitments, deploymentPath: '/caller-selected' }, 'INVALID'],
      [accessor, 'INVALID'], [proxy, 'INVALID'],
      [{ ...commitments, architecture: process.arch === 'x64' ? 'arm64' : 'x64' }, 'TARGET'],
      [{ ...commitments, host: { ...commitments.host, path: '/caller-selected' } }, 'INVALID'],
      [{ ...commitments, host: { ...commitments.host, byteLength: 0 } }, 'LENGTH'],
      [{ ...commitments, canonicalAddon: { ...commitments.canonicalAddon, byteLength: 16777217 } }, 'LENGTH'],
      [{ ...commitments, privatePolicy: { ...commitments.privatePolicy, byteLength: 16385 } }, 'LENGTH'],
      [{ ...commitments, canonicalPolicy: { ...commitments.canonicalPolicy, byteLength: 65537 } }, 'LENGTH'],
      [{ ...commitments, bridge: { ...commitments.bridge, sha256: 'A'.repeat(64) } }, 'INVALID'],
    ];
    for (const [input, reason] of invalidInputs) await assert.rejects(prepare(seed, budget, input), codeIs(reason));
    await assert.rejects(prepare({ get createSealedFile() { assert.fail('seed accessor was evaluated'); } }, budget, commitments), codeIs('INVALID'));
    await assert.rejects(prepare(seed, { checkpoint() { throw new Error('sensitive clock'); } }, commitments), codeIs('ABORTED'));
    assert.equal(seedCalls, 0);
    assert.deepEqual(mock.events, []);
  } else {
    let failure;
    const pending = prepare(seed, budget, commitments);
    if (scenario === 'late-source-acquisition') {
      await mock.acquiredFirst;
      assert.equal(mock.ownership.length, 1);
      assert.equal(mock.closures.length, 0);
      aborted = true;
      mock.releaseFirst();
    }
    try { returnedSet = await pending; } catch (error) { failure = error; }
    const expectedCode = expectedCodes[scenario];
    if (expectedCode === null) {
      assert.equal(failure, undefined);
      assert.deepEqual(Object.keys(returnedSet), ['host', 'bridge', 'canonicalAddon', 'close']);
      assert.ok(Object.isFrozen(returnedSet));
      for (const kind of kinds) {
        const view = returnedSet[kind];
        assert.ok(Object.isFrozen(view));
        assert.deepEqual(Object.keys(view), ['descriptor'], 'no individual close or raw owner is exposed');
        const fd = view.descriptor();
        assert.equal(fd, records.find((record) => record.kind === kind).originalFd);
        const actual = Buffer.alloc(bytes[kind].length);
        assert.equal(readSync(fd, actual, 0, actual.length, 0), actual.length);
        assert.deepEqual(actual, bytes[kind]);
        assert.equal(readSync(fd, Buffer.alloc(1), 0, 1, actual.length), 0);
      }
      assert.ok(mock.ownership.every((owner) => owner.closeAttempts === 1 && owner.closedBeforeReuse), 'all sources close before ownership transfer');
      const closed = returnedSet.close();
      assert.strictEqual(returnedSet.close(), closed, 'cache the first complete close evidence');
      assert.ok(Object.isFrozen(closed));
      const uncertain = ['image-close-uncertain', 'image-close-unknown-errno', 'image-close-zero-errno', 'image-close-throws', 'reentrant-close'].includes(scenario);
      assert.equal(closed.explicitlyClosed, !uncertain);
      for (const kind of kinds) {
        assert.ok(Object.isFrozen(closed[kind]));
        assert.equal(closed[kind].attempted, true);
        assert.equal(closed[kind].explicitlyClosed, !(uncertain && kind === 'bridge'));
        assert.equal(closed[kind].closeErrno, uncertain && kind === 'bridge' ? scenario === 'image-close-uncertain' ? 4 : null : 0);
        assert.throws(() => returnedSet[kind].descriptor(), codeIs('IMAGE_CLOSED'));
      }
      assert.equal(/sensitive|never-disclose|EINTR|EIO/.test(JSON.stringify(closed)), false);
    } else {
      assert.equal(returnedSet, null);
      assert.ok(failure);
      assert.equal(failure.code, `PRIVATE_NATIVE_${expectedCode}`);
      assert.equal(failure.message, failure.code);
      assert.equal(failure.operation, 'verify_installed_service_status_native');
      assert.equal(failure.writes, 0);
      const diagnostics = scenario === 'source-close-uncertain'
        ? [{ code: 'PRIVATE_NATIVE_CLOSE_UNCERTAIN', acquisition: 9 }]
        : scenario === 'partial-close-uncertain'
          ? [{ code: 'PRIVATE_NATIVE_CLOSE_UNCERTAIN', acquisition: 'sealed-host' }]
          : verifierMock ? [{ code: 'PRIVATE_NATIVE_VERIFIER_CLEANUP_UNCERTAIN', acquisition: 'canonical-policy-verifier' }] : [];
      assert.deepEqual(failure.cleanup, diagnostics);
      assert.equal(failure.cleanupUncertain, diagnostics.length !== 0);
      assert.ok(Object.isFrozen(failure.cleanup));
      assert.ok(failure.cleanup.every(Object.isFrozen));
      assert.ok(Object.isFrozen(failure.imageCloses));
      assert.equal(failure.imageCloses.explicitlyClosed, scenario !== 'partial-close-uncertain');
      for (const kind of kinds) {
        const attempted = records.some((record) => record.kind === kind);
        assert.deepEqual(failure.imageCloses[kind], {
          attempted, explicitlyClosed: attempted && scenario !== 'partial-close-uncertain',
          closeErrno: attempted ? scenario === 'partial-close-uncertain' ? 4 : 0 : null,
        });
      }
      assert.equal(/sensitive|never-disclose|EINTR|EIO/.test(JSON.stringify(failure)), false);
      if (verifierMock) {
        assert.deepEqual(verifierMock.closes, verifierMock.opens, 'the pinned verifier never retries an uncertain close');
        assert.equal(verifierMock.opens.length, scenario === 'canonical-policy-close-uncertain' ? 1 : 0);
        assert.equal('closeErrno' in failure.cleanup[0], false, 'TRUST_UNAVAILABLE does not attest an errno or close attempt');
        for (const fd of verifierMock.replacements) assert.ok(fstatSync(fd).isFile());
      }
    }
    const zeroImages = /policy|inventory|signature|signed-addon|missing-canonical|canonical-addon-symlink|canonical-metadata-open/.test(scenario) || scenario === 'late-source-acquisition';
    const expectedCount = zeroImages ? 0
      : ['altered-host', 'abort-after-host', 'second-seal-throws', 'partial-close-uncertain'].includes(scenario) ? 1
        : ['altered-bridge', 'seals-bridge', 'descriptor-bridge', 'abort-after-bridge', 'third-seal-throws'].includes(scenario) ? 2 : 3;
    assert.equal(records.length, expectedCount);
    assert.equal(seedCalls, expectedCount + (['second-seal-throws', 'third-seal-throws', 'partial-close-uncertain'].includes(scenario) ? 1 : 0));
    assert.deepEqual(closeOrder, kinds.slice(0, expectedCount).reverse());
    assert.ok(records.every((record) => record.closeCalls === 1 && record.closedBeforeReuse));
    for (const record of records) {
      assert.equal(record.closeEvidenceReturned,
        !(record.kind === 'bridge' && ['image-close-throws', 'reentrant-close'].includes(scenario)),
        'the fixture must return its injected errno, not throw before the sanitizer receives it');
      const reads = mock.events.slice(record.start).filter((event) => event.kind === 'read' && event.fd === record.originalFd);
      const unmeasured = scenario === `abort-after-${record.kind}` || scenario === `seals-${record.kind}` || scenario === `descriptor-${record.kind}`;
      assert.deepEqual(reads.map(({ length, position }) => ({ length, position })), unmeasured ? [] : [
        { length: bytes[record.kind].length, position: 0 }, { length: 1, position: bytes[record.kind].length },
      ]);
    }
    assert.ok(checkpointCalls > 0);
    assert.ok(mock.ownership.every((owner) => owner.closeAttempts === 1 && owner.closedBeforeReuse));
    if (controller) {
      assert.ok(mock.ownership.every((owner) => !owner.path.includes('/release-keys/') &&
        !/\/build\/Release\/[^/]*manifest/.test(owner.path)),
      'static controller mode never consults production policy or sidecars');
    } else {
      assert.ok(mock.ownership.every((owner) => !owner.path.includes('/controller-keys/') &&
        !owner.path.includes('/controller-metadata/')),
      'production mode never discovers controller policy or metadata');
    }
    assert.ok(mock.closures.every((attempt) => attempt.closedBeforeReuse));
    assert.deepEqual(mock.closures.map((attempt) => attempt.acquisition), [
      ...mock.ownership.slice(0, Math.min(3, mock.ownership.length)).map((owner) => owner.acquisition).reverse(),
      ...mock.ownership.slice(3).map((owner) => owner.acquisition).reverse(),
    ]);
    for (const fd of [...mock.replacements, ...replacements]) {
      assert.equal(fstatSync(fd).size, bytes.host.length);
      const actual = Buffer.alloc(bytes.host.length);
      assert.equal(readSync(fd, actual, 0, actual.length, 0), actual.length);
      assert.deepEqual(actual, bytes.host, 'once-only cleanup did not close a reused sentinel fd');
    }
  }
} finally {
  for (const fd of new Set([...mock.replacements, ...replacements, ...(verifierMock?.replacements ?? []), ...records.filter((record) => record.fd >= 0).map((record) => record.fd)])) {
    try { closeSync(fd); } catch (error) { if (error.code !== 'EBADF') throw error; }
  }
}
parentPort.postMessage({ scenario });
