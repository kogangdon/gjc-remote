// Session tests run against the in-memory fake of the successor native surface.
// The real compiled addon needs root, systemd, /opt/gjc-remote and /var/lib/gjc-remote,
// none of which exist in the build-only guest, so no test here touches it.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { parseCanonicalJsonBytes } from '@gjc-remote/shared/strict-json';

import { successorNativeContract } from '../src/service-successor-native-provenance.js';
import { LINUX_SUCCESSOR_SESSION_REFUSED, openLinuxSuccessorSession } from '../src/service-linux-successor-session.js';
import { SUCCESSOR_FAKE_KEY as KEY, createSuccessorStoreNative } from '../test-fixtures/successor-store-native.mjs';
import { createSuccessorLeaseProof } from '../test-fixtures/successor-lease-proof.mjs';
import { createSuccessorLeaseTrustFixture } from '../test-fixtures/successor-lease-trust.mjs';

const TX = ['transaction', KEY];
const MANIFEST = ['manifest', KEY];
const name = (n) => `entry-${String(n).padStart(16, '0')}.json`;
const json = (value) => Buffer.from(JSON.stringify(value));
const head = (n) => json({ sequence: n });
const entry = (n) => json({ entry: n });
const refused = (extra = {}) => (error) => {
  assert.equal(error.code, LINUX_SUCCESSOR_SESSION_REFUSED);
  assert.equal(typeof error.writes, 'number');
  assert.equal(typeof error.ambiguous, 'boolean');
  for (const [key, value] of Object.entries(extra)) assert.equal(error[key], value, key);
  return true;
};
const HISTORY = `application-linux-x64-r${'0'.repeat(16)}-bootstrap`;
const RESERVE = `application-linux-x64-r${'0'.repeat(15)}1-reserve-${'a'.repeat(64)}-${KEY}`;

function setup({ headSequence = 1, entries = headSequence, layout } = {}) {
  const fake = createSuccessorStoreNative({ layout });
  if (headSequence !== null) fake.seedFile([...TX, 'head.json'], head(headSequence));
  for (let n = 1; n <= entries; n += 1) fake.seedFile([...TX, name(n)], entry(n));
  const session = openLinuxSuccessorSession({ native: fake.native, ...fake.openInput() });
  return { fake, session };
}

const methods = (fake) => fake.calls.map((call) => call.method);
const where = (fake, method) => fake.calls.filter((call) => call.method === method);
const mark = (fake) => fake.calls.length;
const since = (fake, from) => fake.calls.slice(from);

test('locks are acquired artifact, shared-template, service-key and released in reverse after every derived handle', () => {
  const { fake, session } = setup();
  const log = fake.calls;
  assert.deepEqual(methods(fake), ['open_successor_control', 'acquire_successor_lock', 'acquire_successor_lock', 'acquire_successor_lock']);
  assert.deepEqual(where(fake, 'acquire_successor_lock').map((call) => [call.args[1], call.args[2]]),
    [['artifact', null], ['shared-template', null], ['service-key', KEY]]);
  const opened = log.map((call) => call.opened);
  assert.deepEqual([fake.nameOf(session.control), fake.nameOf(session.locks.artifact), fake.nameOf(session.locks.sharedTemplate),
    fake.nameOf(session.locks.serviceKey)], opened);
  assert.equal(Object.isFrozen(session), true);
  session.readJournal();
  const before = mark(fake);
  assert.deepEqual(session.close(), { released: true });
  const closes = since(fake, before).map((call) => call.args[0]);
  assert.deepEqual(closes, [...opened].reverse());
  assert.equal(fake.openHandles(), 0);
  const all = where(fake, 'close_service_handle').map((call) => call.args[0]);
  assert.equal(new Set(all).size, all.length, 'every handle is closed exactly once');
  assert.deepEqual([...all].sort(), fake.calls.filter((call) => call.opened).map((call) => call.opened).sort());
  assert.throws(() => session.close(), refused({ writes: 0, ambiguous: false }));
  assert.equal(where(fake, 'close_service_handle').length, all.length, 'a second close touches nothing');
});

test('the session converts numeric input roles to frozen UID descriptors for native calls and publication', () => {
  const fake = createSuccessorStoreNative();
  const input = fake.openInput();
  let nativeRoles;
  const native = { ...fake.native, open_successor_control: (roles, origin) => {
    nativeRoles = roles;
    return fake.native.open_successor_control(roles, origin);
  } };
  const session = openLinuxSuccessorSession({ native, ...input });
  const roles = Object.freeze({
    management: Object.freeze({ kind: 'uid', value: 'uid:1000' }),
    bot: Object.freeze({ kind: 'uid', value: 'uid:999' }),
    recovery: Object.freeze({ kind: 'uid', value: 'uid:995' }),
    daemon: Object.freeze({ kind: 'uid', value: 'uid:997' }),
    system: Object.freeze({ kind: 'uid', value: 'uid:0' }),
  });
  assert.equal(typeof input.roles.management, 'number');
  assert.deepEqual(session.roles, roles);
  assert.equal(nativeRoles, session.roles);
  assert.ok(Object.isFrozen(session.roles));
  assert.ok(Object.values(session.roles).every((role) => Object.isFrozen(role)));
  assert.deepEqual(fake.calls[0].args, [roles, input.origin]);
  assert.equal(session.writes, 0);
});

test('withLease keeps locks alive until async work settles and close rejection leaves session state unchanged', async () => {
  const { fake, session } = setup();
  let enter;
  let release;
  const entered = new Promise((resolve) => { enter = resolve; });
  const wait = new Promise((resolve) => { release = resolve; });
  const closeCount = () => where(fake, 'close_service_handle').length;
  const beforeCloseCount = closeCount();
  const beforeHandles = fake.openHandles();
  const work = session.withLease(async () => {
    enter();
    await wait;
    return session.readRecord('startup');
  });
  await entered;
  const activeCalls = fake.calls.length;
  assert.throws(() => session.close(), refused({ writes: 0, ambiguous: false }));
  assert.throws(() => session.readRecord('startup'), refused({ writes: 0, ambiguous: false }));
  assert.throws(() => session.publishRecord('startup', Buffer.from('other'), null), refused({ writes: 0, ambiguous: false }));
  await assert.rejects(session.withLease(async () => {}), refused({ writes: 0, ambiguous: false }));
  assert.equal(fake.calls.length, activeCalls, 'competing direct operations and leases do not reach native');
  assert.equal(closeCount(), beforeCloseCount);
  assert.equal(fake.openHandles(), beforeHandles);
  release();
  assert.deepEqual(await work, { present: false });
  assert.deepEqual(session.readRecord('startup'), { present: false }, 'the rejected close did not close the session');
  assert.deepEqual(session.close(), { released: true });
});

test('publication receipt is opaque, lease- and transaction-bound, and cannot be reused', async () => {
  const proof = createSuccessorLeaseProof();
  const fake = createSuccessorStoreNative();
  const session = proof.openLinuxSuccessorSession({ native: fake.native, ...fake.openInput() });
  const input = proof.receiptInput({ transactionId: 'tx-receipt', transactionNonce: '1'.repeat(32),
    preparedFingerprint: '3'.repeat(64),
    reserveObservedFingerprint: '4'.repeat(64), publicationObservedFingerprint: '5'.repeat(64) });
  const expected = proof.receiptBindings(input);
  assert.equal(input.originalBinding.schemaVersion, 3, 'A is represented by its complete schema-three binding');
  assert.equal(expected.originalBindingFingerprint, input.originalBinding.bindingFingerprint);
  let receipt;
  try {
    const beforeUnleasedInspection = fake.calls.length;
    await assert.rejects(proof.inspectLinuxSuccessorPublicationForSession(session, input),
      refused({ writes: 0, ambiguous: false }));
    assert.equal(fake.calls.length, beforeUnleasedInspection, 'inspection without a lease reaches no native method');

    const digestOnlyInput = { ...input, originalBindingFingerprint: 'f'.repeat(64) };
    delete digestOnlyInput.originalCandidate;
    delete digestOnlyInput.originalBinding;
    const rootsBeforeDigestOnly = proof.externalRootInspections().length;
    await assert.rejects(session.withLease(() => proof.inspectLinuxSuccessorPublicationForSession(session, digestOnlyInput)),
      refused({ writes: 0, ambiguous: false }));
    assert.equal(proof.externalRootInspections().length, rootsBeforeDigestOnly,
      'a caller digest cannot issue a receipt or trigger a publication inspection');

    const rootsBeforeReceipt = proof.externalRootInspections().length;
    receipt = await session.withLease(() => proof.inspectLinuxSuccessorPublicationForSession(session, input));
    const inspectedRoots = proof.externalRootInspections().slice(rootsBeforeReceipt);
    const originalRoot = `/opt/gjc-remote/releases/${proof.originalBinding.artifactFingerprint}`;
    const successorRoot = `/opt/gjc-remote/releases/${proof.binding.artifactFingerprint}`;
    assert.notEqual(originalRoot, successorRoot);
    assert.deepEqual([...new Set(inspectedRoots)].sort(), [originalRoot, successorRoot].sort());
    assert.equal(inspectedRoots.filter((path) => path === originalRoot).length, 2);
    assert.equal(inspectedRoots.filter((path) => path === successorRoot).length, 2);
    assert.equal(Object.getPrototypeOf(receipt), null);
    assert.deepEqual(Reflect.ownKeys(receipt), []);
    assert.equal(Object.isFrozen(receipt), true);
    assert.equal(session.writes, 0);

    await assert.rejects(session.withLease(() => proof.consumeLinuxSuccessorPublicationReceipt(session, receipt, expected)),
      refused({ writes: 0, ambiguous: false }));

    const transactionBoundInput = proof.receiptInput({ ...input, transactionId: 'tx-second' });
    await session.withLease(async () => {
      const transactionReceipt = await proof.inspectLinuxSuccessorPublicationForSession(session, transactionBoundInput);
      const copiedReceipt = structuredClone(transactionReceipt);
      assert.throws(() => proof.consumeLinuxSuccessorPublicationReceipt(session, copiedReceipt,
        proof.receiptBindings(transactionBoundInput)), refused({ writes: 0, ambiguous: false }));
      assert.throws(() => proof.consumeLinuxSuccessorPublicationReceipt(session, transactionReceipt,
        { ...proof.receiptBindings(transactionBoundInput), transactionId: 'tx-other' }),
      refused({ writes: 0, ambiguous: false }));
      assert.throws(() => proof.consumeLinuxSuccessorPublicationReceipt(session, transactionReceipt,
        proof.receiptBindings(transactionBoundInput)), refused({ writes: 0, ambiguous: false }));
    });
    assert.equal(session.writes, 0);
    assert.equal(proof.openExternalHandles(), 0);
  } finally {
    session.close();
  }
  assert.equal(fake.openHandles(), 0);
});

test('each release has its own inspection bound', async (t) => {
  const proof = createSuccessorLeaseProof();
  const fake = createSuccessorStoreNative();
  const session = proof.openLinuxSuccessorSession({ native: fake.native, ...fake.openInput() });
  t.after(() => session.close());
  const input = proof.receiptInput({ transactionId: 'tx-slow', transactionNonce: '1'.repeat(32),
    preparedFingerprint: '3'.repeat(64), reserveObservedFingerprint: '4'.repeat(64),
    publicationObservedFingerprint: '5'.repeat(64) });
  // Two root listings per release: 1,000 s each, 2,000 s for the pair.
  t.mock.method(performance, 'now', () => proof.externalRootInspections().length * 500_000);
  const receipt = await session.withLease(() => proof.inspectLinuxSuccessorPublicationForSession(session, input));
  assert.equal(Object.isFrozen(receipt), true);
  assert.equal(performance.now(), 2_000_000);
});

test('isolated product pin, Linux SDK inspection, publication scan and receipt compose without verifier doubles', async (t) => {
  const trust = await createSuccessorLeaseTrustFixture();
  t.after(() => trust.dispose());

  for (const release of [trust.original, trust.successor]) {
    const inspected = await trust.inspectLinuxCandidate(release.candidate, release.captured);
    assert.equal(inspected.subject.sdkContract.packageName, '@gajae-code/coding-agent');
    assert.equal(inspected.subject.sdkContract.packageVersion, '0.20.0');
    assert.equal(inspected.nativeMetadata.addonBytesVerification, 'required');
  }

  const proof = trust.createProof();
  const nativeStore = createSuccessorStoreNative();
  const session = proof.openLinuxSuccessorSession({ native: nativeStore.native, ...nativeStore.openInput() });
  const input = proof.receiptInput({ transactionId: 'tx-real-inspection', transactionNonce: 'b'.repeat(32),
    preparedFingerprint: 'c'.repeat(64), reserveObservedFingerprint: 'd'.repeat(64),
    publicationObservedFingerprint: 'e'.repeat(64) });
  const expected = proof.receiptBindings(input);
  try {
    const receipt = await session.withLease(async () => {
      const observed = await proof.inspectLinuxSuccessorPublicationForSession(session, input);
      assert.equal(proof.consumeLinuxSuccessorPublicationReceipt(session, observed, expected), true);
      return observed;
    });
    assert.equal(Object.getPrototypeOf(receipt), null);
    assert.deepEqual(Reflect.ownKeys(receipt), []);
    assert.equal(session.writes, 0);

    const unpinnedManifest = Object.freeze({ ...trust.successor.candidate.manifest });
    const unpinnedCandidate = Object.freeze({ manifest: unpinnedManifest,
      inspection: trust.successor.candidate.inspection });
    const unpinnedProof = trust.createProof();
    const unpinnedStore = createSuccessorStoreNative();
    const unpinnedSession = unpinnedProof.openLinuxSuccessorSession({ native: unpinnedStore.native,
      ...unpinnedStore.openInput() });
    try {
      const unpinnedInput = Object.freeze({ ...unpinnedProof.receiptInput({ transactionId: 'tx-unpinned',
        transactionNonce: 'f'.repeat(32), preparedFingerprint: '1'.repeat(64),
        reserveObservedFingerprint: '2'.repeat(64), publicationObservedFingerprint: '3'.repeat(64) }),
      candidate: unpinnedCandidate });
      await assert.rejects(unpinnedSession.withLease(() =>
        unpinnedProof.inspectLinuxSuccessorPublicationForSession(unpinnedSession, unpinnedInput)), (error) => {
        assert.equal(error.code, 'SERVICE_LINUX_SUCCESSOR_PUBLICATION_REFUSED');
        assert.equal(error.writes, 0);
        assert.equal(error.ambiguous, false);
        return true;
      });
      assert.equal(unpinnedProof.openExternalHandles(), 0);
    } finally {
      unpinnedSession.close();
    }
    assert.equal(unpinnedStore.openHandles(), 0);

    await assert.rejects(trust.inspectLinuxCandidate(trust.badNativeSignature.candidate,
      trust.badNativeSignature.captured), { code: 'NATIVE_PROVENANCE_SIGNATURE_INVALID' });
    const badProof = trust.createProof(trust.badNativeSignature);
    const badStore = createSuccessorStoreNative();
    const badSession = badProof.openLinuxSuccessorSession({ native: badStore.native, ...badStore.openInput() });
    try {
      const badInput = badProof.receiptInput({ transactionId: 'tx-bad-native-signature',
        transactionNonce: '4'.repeat(32), preparedFingerprint: '5'.repeat(64),
        reserveObservedFingerprint: '6'.repeat(64), publicationObservedFingerprint: '7'.repeat(64) });
      await assert.rejects(badSession.withLease(() =>
        badProof.inspectLinuxSuccessorPublicationForSession(badSession, badInput)), (error) => {
        assert.equal(error.code, 'SERVICE_LINUX_SUCCESSOR_PUBLICATION_REFUSED');
        assert.equal(error.writes, 0);
        assert.equal(error.ambiguous, false);
        return true;
      });
      assert.equal(badProof.openExternalHandles(), 0);
    } finally {
      badSession.close();
    }
    assert.equal(badStore.openHandles(), 0);
  } finally {
    session.close();
  }
  assert.equal(nativeStore.openHandles(), 0);
  assert.equal(proof.openExternalHandles(), 0);
});

test('a receipt issued by another session cannot authorize this session', async () => {
  const proof = createSuccessorLeaseProof();
  const firstFake = createSuccessorStoreNative();
  const secondFake = createSuccessorStoreNative();
  const first = proof.openLinuxSuccessorSession({ native: firstFake.native, ...firstFake.openInput() });
  const second = proof.openLinuxSuccessorSession({ native: secondFake.native, ...secondFake.openInput() });
  const input = proof.receiptInput({ transactionId: 'tx-cross-session', transactionNonce: '6'.repeat(32),
    preparedFingerprint: '8'.repeat(64),
    reserveObservedFingerprint: '9'.repeat(64), publicationObservedFingerprint: 'a'.repeat(64) });
  try {
    const receipt = await first.withLease(() => proof.inspectLinuxSuccessorPublicationForSession(first, input));
    await assert.rejects(second.withLease(() => proof.consumeLinuxSuccessorPublicationReceipt(second, receipt,
      proof.receiptBindings(input))), refused({ writes: 0, ambiguous: false }));
    assert.equal(first.writes, 0);
    assert.equal(second.writes, 0);
    assert.equal(proof.openExternalHandles(), 0);
  } finally {
    first.close();
    second.close();
  }
  assert.equal(firstFake.openHandles(), 0);
  assert.equal(secondFake.openHandles(), 0);
});

test('async descendants cannot reuse an expired lease between or during later leases', async () => {
  const { fake, session } = setup();
  const stale = refused({ writes: 0, ambiguous: false });
  let trigger, descendant;
  const wait = new Promise(resolve => { trigger = resolve; });
  await session.withLease(async () => {
    descendant = wait.then(async () => {
      assert.throws(() => session.readRecord('startup'), stale);
      assert.throws(() => session.close(), stale);
      await assert.rejects(session.withLease(async () => {}), stale);
    });
  });
  const before = fake.calls.length;
  await session.withLease(async () => {
    trigger();
    await descendant;
    assert.equal(fake.calls.length, before);
    assert.deepEqual(session.readRecord('startup'), { present: false });
  });
  assert.ok(fake.calls.length > before);
  assert.deepEqual(session.close(), { released: true });
});

test('open refuses anything but exact plain data and calls no native method', () => {
  const fake = createSuccessorStoreNative();
  const good = () => ({ native: fake.native, ...fake.openInput() });
  const mutations = {
    'extra input key': (input) => ({ ...input, extra: 1 }),
    'missing native function': (input) => ({ ...input, native: { ...fake.native, read_service_file: undefined } }),
    'proxied native function': (input) => ({ ...input, native: { ...fake.native, read_service_file: new Proxy(fake.native.read_service_file, {}) } }),
    'roles accessor': (input) => ({ ...input, roles: Object.defineProperty({ ...input.roles }, 'bot', { enumerable: true, get: () => 999 }) }),
    'roles proxy': (input) => ({ ...input, roles: new Proxy(input.roles, {}) }),
    'roles extra key': (input) => ({ ...input, roles: { ...input.roles, extra: 1 } }),
    'roles not uint32': (input) => ({ ...input, roles: { ...input.roles, bot: -1 } }),
    'origin extra key': (input) => ({ ...input, origin: { ...input.origin, extra: 1 } }),
    'origin binding not hex': (input) => ({ ...input, origin: { ...input.origin, bindingFingerprint: 'x' } }),
    'origin identity extra key': (input) => ({ ...input, origin: { ...input.origin, history: { ...input.origin.history, extra: 1 } } }),
    'origin identity bad kind': (input) => ({ ...input, origin: { ...input.origin, history: { ...input.origin.history, kind: 'win32' } } }),
    'lock scope missing': (input) => ({ ...input, locks: { artifact: input.locks.artifact, 'service-key': input.locks['service-key'] } }),
    'lock pair extra key': (input) => ({ ...input, locks: { ...input.locks, artifact: { ...input.locks.artifact, extra: 1 } } }),
    'lock witness not identity': (input) => ({ ...input, locks: { ...input.locks, artifact: { ...input.locks.artifact, witness: null } } }),
    'input proxy': (input) => new Proxy(input, {}),
  };
  for (const [label, mutate] of Object.entries(mutations)) {
    assert.throws(() => openLinuxSuccessorSession(mutate(good())), refused({ writes: 0, ambiguous: false }), label);
  }
  assert.throws(() => openLinuxSuccessorSession(null), refused({ ambiguous: false }));
  assert.equal(fake.calls.length, 0);
});

test('a failure while opening drains every handle already opened, in reverse, and reports the native writes', () => {
  const fake = createSuccessorStoreNative();
  fake.failCall('acquire_successor_lock', 3, { code: 'SERVICE_PENDING', writes: 0, ambiguous: false });
  assert.throws(() => openLinuxSuccessorSession({ native: fake.native, ...fake.openInput() }), refused({ writes: 0, ambiguous: false }));
  const opened = fake.calls.filter((call) => call.opened).map((call) => call.opened);
  assert.equal(opened.length, 3);
  assert.deepEqual(where(fake, 'close_service_handle').map((call) => call.args[0]), [...opened].reverse());
  assert.equal(fake.openHandles(), 0);
});

test('a close failure while draining a failed open is reported and the rest are still closed', () => {
  const fake = createSuccessorStoreNative();
  fake.failCall('acquire_successor_lock', 2, { code: 'SERVICE_PENDING', writes: 0, ambiguous: false });
  fake.failClose(1);
  assert.throws(() => openLinuxSuccessorSession({ native: fake.native, ...fake.openInput() }), refused({ ambiguous: true }));
  assert.equal(where(fake, 'close_service_handle').length, 2);
});

test('open refuses a root binding that is not the one retained by the caller and releases what it holds', () => {
  const fake = createSuccessorStoreNative();
  const wrong = { ...fake.native, open_successor_control: (...args) => ({ ...fake.native.open_successor_control(...args),
    rootBinding: { directoryIdentities: {}, bindingFingerprint: 'f'.repeat(64) } }) };
  assert.throws(() => openLinuxSuccessorSession({ native: wrong, ...fake.openInput() }), refused({ ambiguous: true }));
  assert.equal(fake.openHandles(), 0);
  assert.equal(where(fake, 'acquire_successor_lock').length, 0);
});

test('the session calls only exports named in the native contract and only with the held locks', () => {
  const { fake, session } = setup();
  session.readJournal();
  session.appendEntry(entry(2), head(2));
  session.readRecord('references');
  session.close();
  for (const method of new Set(methods(fake))) assert.ok(successorNativeContract.capabilities.includes(method), method);
  const locks = new Set(where(fake, 'acquire_successor_lock').map((call) => call.opened));
  const lockArgs = { list_service_directory: 2, publish_service_file_atomic: 4, remove_service_object_exact: 3, open_service_directory: 4 };
  for (const [method, index] of Object.entries(lockArgs)) {
    for (const call of where(fake, method)) assert.ok(call.args[index] === null || locks.has(call.args[index]), method);
  }
});

test('readJournal returns the entries up to the head in order, no pending entry, with the facts of this session', () => {
  const { session } = setup({ headSequence: 2 });
  const journal = session.readJournal();
  assert.equal(journal.pending, null);
  assert.deepEqual(journal.entries.map((item) => item.sequence), [1, 2]);
  assert.deepEqual(journal.entries.map((item) => item.bytes), [entry(1), entry(2)]);
  assert.deepEqual(journal.head.bytes, head(2));
  assert.equal(journal.head.facts.size, head(2).length);
  assert.equal(journal.entries[0].facts.kind, 'linux-file-v1');
});

test('readJournal reports the one entry beyond the head as pending and not as an entry', () => {
  const { session } = setup({ headSequence: 1, entries: 2 });
  const journal = session.readJournal();
  assert.deepEqual(journal.entries.map((item) => item.sequence), [1]);
  assert.equal(journal.pending.sequence, 2);
  assert.deepEqual(journal.pending.bytes, entry(2));
});

test('readJournal refuses two entries beyond the head', () => {
  const { session } = setup({ headSequence: 1, entries: 3 });
  assert.throws(() => session.readJournal(), refused({ writes: 0, ambiguous: false }));
});

test('readJournal refuses a gap, a missing entry, an unknown name and a missing or malformed head', () => {
  const gap = setup({ headSequence: 3, entries: 0 });
  gap.fake.seedFile([...TX, name(1)], entry(1));
  gap.fake.seedFile([...TX, name(3)], entry(3));
  assert.throws(() => gap.session.readJournal(), refused({ ambiguous: false }));

  const missing = setup({ headSequence: 2, entries: 1 });
  assert.throws(() => missing.session.readJournal(), refused({ ambiguous: false }));

  const unknown = setup({ headSequence: 1 });
  unknown.fake.seedFile([...TX, 'entry-1.json'], entry(9));
  assert.throws(() => unknown.session.readJournal(), refused({ ambiguous: false }));
  unknown.fake.tamper([...TX, 'entry-1.json'], entry(9));
  const stray = setup({ headSequence: 1 });
  stray.fake.seedFile([...TX, 'head.json.tmp'], entry(9));
  assert.throws(() => stray.session.readJournal(), refused({ ambiguous: false }));

  const noHead = setup({ headSequence: null, entries: 0 });
  assert.throws(() => noHead.session.readJournal(), refused({ ambiguous: false }));

  const bad = setup({ headSequence: 1 });
  bad.fake.tamper([...TX, 'head.json'], Buffer.from('{"sequence":0}'));
  assert.throws(() => bad.session.readJournal(), refused({ ambiguous: false }));
  bad.fake.tamper([...TX, 'head.json'], Buffer.from('not json'));
  assert.throws(() => bad.session.readJournal(), refused({ ambiguous: false }));
});

test('readJournal refuses a journal directory entry that is not a file', () => {
  const { fake, session } = setup();
  fake.makeDirectory([...TX, name(2)]);
  assert.throws(() => session.readJournal(), refused({ ambiguous: false }));
});

test('readJournal refuses a directory of the service key that does not exist and creates nothing', () => {
  const fake = createSuccessorStoreNative({ layout: false });
  fake.makeDirectory(['transaction']);
  const session = openLinuxSuccessorSession({ native: fake.native, ...fake.openInput() });
  assert.throws(() => session.readJournal(), refused({ ambiguous: false }));
  assert.equal(where(fake, 'publish_service_file_atomic').length, 0);
  assert.equal(where(fake, 'open_service_directory').filter((call) => call.args[2] === 'create-new').length, 0);
});

test('directories are opened only with identities obtained from the root binding or a listing in this session', () => {
  const { fake, session } = setup();
  session.readJournal();
  session.readRecord('manifest:current');
  const opens = where(fake, 'open_service_directory');
  assert.ok(opens.length >= 4);
  for (const call of opens) assert.notEqual(call.args[3], null);
  const nested = opens.filter((call) => call.args[1] === KEY);
  assert.ok(nested.length >= 2);
  for (const call of nested) {
    const parent = call.args[0];
    const listing = fake.calls.find((item) => item.method === 'list_service_directory' && item.args[0] === parent);
    assert.ok(listing && fake.calls.indexOf(listing) < fake.calls.indexOf(call), 'the parent was listed first');
  }
});

test('appendEntry publishes the entry create-only before the head, which compares against the bytes and facts read', () => {
  const { fake, session } = setup();
  const journal = session.readJournal();
  const from = mark(fake);
  const result = session.appendEntry(entry(2), head(2));
  assert.equal(result.sequence, 2);
  assert.equal(result.writes, 3);
  assert.equal(session.writes, 3);
  const publishes = since(fake, from).filter((call) => call.method === 'publish_service_file_atomic');
  assert.deepEqual(publishes.map((call) => call.args[1]), [name(2), 'head.json']);
  assert.equal(publishes[0].args[3], null);
  assert.deepEqual(publishes[1].args[3], { facts: journal.head.facts, bytes: { bytes: journal.head.bytes.toString('hex') } });
  assert.deepEqual(fake.bytesAt([...TX, name(2)]), entry(2));
  assert.deepEqual(fake.bytesAt([...TX, 'head.json']), head(2));
  assert.deepEqual(since(fake, from).filter((call) => call.method === 'publish_service_file_atomic' || call.method === 'remove_service_object_exact')
    .map((call) => call.args[1]), [name(2), 'head.json']);
});

test('appendEntry refuses when the head changed since it was read and writes neither file', () => {
  const { fake, session } = setup();
  session.readJournal();
  fake.tamper([...TX, 'head.json'], head(1));
  const from = mark(fake);
  assert.throws(() => session.appendEntry(entry(2), head(2)), refused({ writes: 0, ambiguous: false }));
  assert.equal(since(fake, from).filter((call) => call.method === 'publish_service_file_atomic').length, 0);
  assert.equal(fake.bytesAt([...TX, name(2)]), null);
  assert.equal(session.writes, 0);
});

test('appendEntry refuses when a published entry changed since it was read and writes neither file', () => {
  const { fake, session } = setup();
  session.readJournal();
  fake.tamper([...TX, name(1)], entry(1));
  assert.throws(() => session.appendEntry(entry(2), head(2)), refused({ writes: 0, ambiguous: false }));
  assert.equal(where(fake, 'publish_service_file_atomic').length, 0);
});

test('appendEntry refuses when a journal file appeared since the read', () => {
  const { fake, session } = setup();
  session.readJournal();
  fake.seedFile([...TX, name(2)], entry(2));
  assert.throws(() => session.appendEntry(entry(3), head(2)), refused({ writes: 0, ambiguous: false }));
  assert.equal(where(fake, 'publish_service_file_atomic').length, 0);
});

test('appendEntry reports the written entry and makes the session unusable when the head compare-and-set fails', () => {
  const { fake, session } = setup();
  session.readJournal();
  fake.failCall('publish_service_file_atomic', 2, { code: 'SERVICE_STALE', writes: 0, ambiguous: false });
  assert.throws(() => session.appendEntry(entry(2), head(2)), refused({ writes: 1, ambiguous: true }));
  assert.deepEqual(fake.bytesAt([...TX, name(2)]), entry(2));
  assert.equal(session.writes, 1);
  const from = mark(fake);
  assert.throws(() => session.readJournal(), refused({ ambiguous: true }));
  assert.equal(fake.calls.length, from, 'nothing but close works afterwards');
  assert.deepEqual(session.close, session.close);
  assert.throws(() => session.close(), refused({ ambiguous: true }));
  assert.equal(fake.openHandles(), 0);
});

test('appendEntry reports an uncertain head CAS after the replacement rename already took effect', () => {
  const { fake, session } = setup();
  session.readJournal();
  fake.failCall('publish_service_file_atomic', 2,
    { code: 'SERVICE_IO_FAILED', writes: 2, ambiguous: true }, { afterEffect: true });
  assert.throws(() => session.appendEntry(entry(2), head(2)), (error) => {
    refused({ writes: 3, ambiguous: true })(error);
    assert.match(error.message, /head CAS outcome is uncertain/);
    return true;
  });
  assert.deepEqual(fake.bytesAt([...TX, name(2)]), entry(2));
  assert.deepEqual(fake.bytesAt([...TX, 'head.json']), head(2), 'the head replacement took effect before the injected fault');
  assert.equal(session.writes, 3);
  assert.throws(() => session.readJournal(), refused({ ambiguous: true }));
  assert.throws(() => session.close(), refused({ ambiguous: true }));
  assert.equal(fake.openHandles(), 0);
});

test('appendEntry refuses a native failure of the entry publication with the native write count and is ambiguous only when native says so', () => {
  const { fake, session } = setup();
  session.readJournal();
  fake.failCall('publish_service_file_atomic', 1, { code: 'SERVICE_IO_FAILED', writes: 0, ambiguous: false });
  assert.throws(() => session.appendEntry(entry(2), head(2)), refused({ writes: 0, ambiguous: false }));
  assert.equal(fake.bytesAt([...TX, name(2)]), null);
});

test('appendEntry needs a journal read in this session, a matching head sequence and no pending entry, and cannot be repeated blindly', () => {
  const unread = setup();
  assert.throws(() => unread.session.appendEntry(entry(2), head(2)), refused({ writes: 0, ambiguous: false }));
  assert.equal(where(unread.fake, 'publish_service_file_atomic').length, 0);

  const { fake, session } = setup();
  session.readJournal();
  assert.throws(() => session.appendEntry(entry(2), head(3)), refused({ ambiguous: false }));
  assert.throws(() => session.appendEntry(entry(2), head(2)), refused({ ambiguous: false }), 'a refused call forgets the read');

  const pending = setup({ headSequence: 1, entries: 2 });
  pending.session.readJournal();
  assert.throws(() => pending.session.appendEntry(entry(3), head(2)), refused({ ambiguous: false }));

  const again = setup();
  again.session.readJournal();
  again.session.appendEntry(entry(2), head(2));
  assert.throws(() => again.session.appendEntry(entry(3), head(3)), refused({ ambiguous: false }));
  assert.equal(where(again.fake, 'publish_service_file_atomic').length, 2);
  void fake;
});

test('appendEntry refuses non-buffer, empty, proxied and oversized bytes', () => {
  for (const bad of ['text', new Uint8Array(3), Buffer.alloc(0), new Proxy(Buffer.from('{}'), {}), null]) {
    const { fake, session } = setup();
    session.readJournal();
    assert.throws(() => session.appendEntry(bad, head(2)), refused({ ambiguous: false }));
    assert.throws(() => session.readJournal.call(null) && session.appendEntry(entry(2), bad), refused({ ambiguous: false }));
    assert.equal(where(fake, 'publish_service_file_atomic').length, 0);
  }
});

test('bytes handed to the session and returned from it are copies', () => {
  const fake = createSuccessorStoreNative();
  fake.seedFile(['reference', `${KEY}.json`], Buffer.from('ref'));
  const held = [];
  const spying = { ...fake.native, read_service_file: (...args) => {
    const result = fake.native.read_service_file(...args);
    if (result !== null) held.push(result.bytes);
    return result;
  } };
  const session = openLinuxSuccessorSession({ native: spying, ...fake.openInput() });
  const read = session.readRecord('references');
  assert.notEqual(read.bytes, held[0]);
  read.bytes.fill(0);
  assert.deepEqual(held[0], Buffer.from('ref'));
});

test('a published payload reaches the native layer as a copy of the caller buffer', () => {
  const fake = createSuccessorStoreNative();
  const seen = [];
  const capturing = { ...fake.native, publish_service_file_atomic: (parent, file, bytes, ...rest) => {
    seen.push(bytes);
    return fake.native.publish_service_file_atomic(parent, file, bytes, ...rest);
  } };
  const session = openLinuxSuccessorSession({ native: capturing, ...fake.openInput() });
  const payload = Buffer.from('payload');
  session.publishRecord('manifest:current', payload, null);
  assert.notEqual(seen[0], payload);
  assert.deepEqual(seen[0], payload);
});

test('a missing record reads as {present:false}; a present one returns bytes and facts', () => {
  const { fake, session } = setup();
  assert.deepEqual(session.readRecord('manifest:previous'), { present: false });
  assert.deepEqual(session.readRecord('startup'), { present: false });
  fake.seedFile([...MANIFEST, 'current.json'], Buffer.from('cur'));
  const read = session.readRecord('manifest:current');
  assert.equal(read.present, true);
  assert.deepEqual(read.bytes, Buffer.from('cur'));
  assert.equal(read.facts.size, 3);
  assert.deepEqual(where(fake, 'read_service_file').at(-1).args.slice(1), ['current.json', 16 * 1024 * 1024]);
});

test('record names map to exactly the layout files and unknown names are refused without a native call', () => {
  const { fake, session } = setup();
  const layout = {
    'manifest:current': [MANIFEST, 'current.json'], 'manifest:previous': [MANIFEST, 'previous.json'],
    'resource:current': [MANIFEST, 'current-resource.json'], 'resource:previous': [MANIFEST, 'previous-resource.json'],
    startup: [MANIFEST, 'startup.json'], references: [['reference'], `${KEY}.json`],
    floor: [['floor'], 'application-linux-x64.json'], 'floor-witness': [['floor'], 'application-linux-x64.witness.json'],
  };
  for (const [record, [dir, file]] of Object.entries(layout)) {
    fake.seedFile([...dir, file], Buffer.from(record));
    assert.deepEqual(session.readRecord(record).bytes, Buffer.from(record), record);
  }
  assert.deepEqual(session.readRecord('tombstone'), { present: false });
  const from = mark(fake);
  for (const bad of ['', 'manifest', 'manual', '__proto__', 'toString', 'hasOwnProperty', 'floor/history', undefined, 1, null]) {
    assert.throws(() => session.readRecord(bad), refused({ ambiguous: false }), String(bad));
    assert.throws(() => session.publishRecord(bad, Buffer.from('x'), null), refused({ ambiguous: false }), String(bad));
  }
  assert.equal(fake.calls.length, from);
});

test('every publish passes the caller exact expected operand and returns the native facts', () => {
  const { fake, session } = setup();
  const created = session.publishRecord('manifest:current', Buffer.from('one'), null);
  assert.equal(created.writes, 1);
  assert.equal(session.writes, 1);
  const expected = { bytes: Buffer.from('one'), facts: created.facts };
  const replaced = session.publishRecord('manifest:current', Buffer.from('two'), expected);
  assert.equal(replaced.writes, 2);
  const publishes = where(fake, 'publish_service_file_atomic');
  assert.equal(publishes[0].args[3], null);
  assert.deepEqual(publishes[1].args[3], { facts: created.facts, bytes: { bytes: Buffer.from('one').toString('hex') } });
  assert.deepEqual(fake.bytesAt([...MANIFEST, 'current.json']), Buffer.from('two'));
  assert.deepEqual(replaced.facts, session.readRecord('manifest:current').facts);
  assert.equal(session.writes, 3);
});

test('a stale expected operand is refused by native and nothing is overwritten', () => {
  const { fake, session } = setup();
  const created = session.publishRecord('startup', Buffer.from('one'), null);
  fake.tamper([...MANIFEST, 'startup.json'], Buffer.from('one'));
  assert.throws(() => session.publishRecord('startup', Buffer.from('two'), { bytes: Buffer.from('one'), facts: created.facts }),
    refused({ writes: 0, ambiguous: false }));
  assert.deepEqual(fake.bytesAt([...MANIFEST, 'startup.json']), Buffer.from('one'));
  assert.throws(() => session.publishRecord('startup', Buffer.from('two'), null), refused({ ambiguous: false }));
  assert.equal(session.readRecord('startup').present, true, 'a refused call leaves the session usable');
});

test('the expected operand must be exact plain data whose facts describe its bytes', () => {
  const { fake, session } = setup();
  const created = session.publishRecord('startup', Buffer.from('one'), null);
  const good = { bytes: Buffer.from('one'), facts: created.facts };
  const from = mark(fake);
  const bad = {
    extra: { ...good, extra: 1 },
    missing: { bytes: good.bytes },
    accessor: Object.defineProperty({ facts: good.facts }, 'bytes', { enumerable: true, get: () => good.bytes }),
    proxy: new Proxy(good, {}),
    'bytes differ from facts': { bytes: Buffer.from('uno'), facts: good.facts },
    'facts extra key': { bytes: good.bytes, facts: { ...good.facts, extra: 1 } },
    'facts wrong kind': { bytes: good.bytes, facts: { ...good.facts, kind: 'win32-file-v1' } },
    'bytes not buffer': { bytes: 'one', facts: good.facts },
    string: 'one',
  };
  for (const [label, operand] of Object.entries(bad)) {
    assert.throws(() => session.publishRecord('startup', Buffer.from('two'), operand), refused({ writes: 0, ambiguous: false }), label);
    assert.throws(() => session.removeRecord('startup', operand), refused({ writes: 0, ambiguous: false }), label);
  }
  assert.equal(fake.calls.length, from);
});

test('operand kinds follow the layout: create-only for tombstone and floor history, compare-and-set for references and floor', () => {
  const { fake, session } = setup();
  fake.seedFile(['reference', `${KEY}.json`], Buffer.from('ref'));
  fake.seedFile(['floor', 'application-linux-x64.json'], Buffer.from('floor'));
  const from = mark(fake);
  assert.throws(() => session.publishRecord('references', Buffer.from('x'), null), refused({ ambiguous: false }));
  assert.throws(() => session.publishRecord('floor', Buffer.from('x'), null), refused({ ambiguous: false }));
  assert.throws(() => session.publishRecord('floor-witness', Buffer.from('x'), null), refused({ ambiguous: false }));
  const facts = session.readRecord('references').facts;
  assert.throws(() => session.publishRecord('tombstone', Buffer.from('x'), { bytes: Buffer.from('ref'), facts }), refused({ ambiguous: false }));
  assert.equal(where(fake, 'publish_service_file_atomic').length, 0);
  assert.equal(since(fake, from).filter((call) => call.method === 'open_service_directory').filter((call) => call.args[2] === 'create-new').length, 0);
  const done = session.publishRecord('references', Buffer.from('ref2'), { bytes: Buffer.from('ref'), facts });
  assert.equal(done.writes, 2);
});

test('the tombstone directory is created only when the tombstone is first published', () => {
  const { fake, session } = setup();
  const creates = () => where(fake, 'open_service_directory').filter((call) => call.args[2] === 'create-new');
  assert.deepEqual(session.readRecord('tombstone'), { present: false });
  assert.equal(creates().length, 0);
  assert.equal(fake.namesAt(['tombstone']).length, 0);
  const first = session.publishRecord('tombstone', Buffer.from('t1'), null);
  assert.equal(first.writes, 2);
  assert.equal(creates().length, 1);
  assert.deepEqual([creates()[0].args[1], creates()[0].args[3]], [KEY, null]);
  assert.deepEqual(fake.bytesAt(['tombstone', KEY, 'current.json']), Buffer.from('t1'));
  assert.throws(() => session.publishRecord('tombstone', Buffer.from('t2'), null), refused({ ambiguous: false }));
  assert.equal(creates().length, 1, 'an existing directory is opened, never created again');
  assert.deepEqual(session.readRecord('tombstone').bytes, Buffer.from('t1'));
  const manifest = setup();
  manifest.session.publishRecord('manifest:current', Buffer.from('m'), null);
  assert.equal(where(manifest.fake, 'open_service_directory').filter((call) => call.args[2] === 'create-new').length, 0);
});

test('a missing manifest directory of the service key is refused, never created', () => {
  const fake = createSuccessorStoreNative({ layout: false });
  fake.makeDirectory(['manifest']);
  const session = openLinuxSuccessorSession({ native: fake.native, ...fake.openInput() });
  assert.throws(() => session.publishRecord('manifest:current', Buffer.from('m'), null), refused({ ambiguous: false }));
  assert.throws(() => session.readRecord('manifest:current'), refused({ ambiguous: false }));
  assert.equal(where(fake, 'open_service_directory').filter((call) => call.args[2] === 'create-new').length, 0);
});

test('removeRecord passes the exact expected operand and removes only manifest records', () => {
  const { fake, session } = setup();
  const created = session.publishRecord('manifest:previous', Buffer.from('p'), null);
  const expected = { bytes: Buffer.from('p'), facts: created.facts };
  const before = mark(fake);
  assert.deepEqual(session.removeRecord('manifest:previous', expected), { removed: true, writes: 1 });
  const removal = since(fake, before).find((call) => call.method === 'remove_service_object_exact');
  assert.deepEqual(removal.args.slice(1, 3), ['previous.json', { facts: created.facts, bytes: { bytes: Buffer.from('p').toString('hex') } }]);
  assert.equal(fake.bytesAt([...MANIFEST, 'previous.json']), null);
  assert.equal(session.writes, 2);
  for (const record of ['references', 'tombstone', 'floor', 'floor-witness', 'nope']) {
    assert.throws(() => session.removeRecord(record, expected), refused({ ambiguous: false }), record);
  }
  assert.throws(() => session.removeRecord('manifest:current', null), refused({ ambiguous: false }));
  assert.equal(where(fake, 'remove_service_object_exact').length, 1);
});

test('a stale removal is refused with no write and leaves the file', () => {
  const { fake, session } = setup();
  const created = session.publishRecord('resource:current', Buffer.from('r'), null);
  fake.tamper([...MANIFEST, 'current-resource.json'], Buffer.from('r'));
  assert.throws(() => session.removeRecord('resource:current', { bytes: Buffer.from('r'), facts: created.facts }),
    refused({ writes: 0, ambiguous: false }));
  assert.deepEqual(fake.bytesAt([...MANIFEST, 'current-resource.json']), Buffer.from('r'));
});

test('floor history: list, create, read and publish use only issued names and the two history files', () => {
  const { fake, session } = setup();
  fake.makeDirectory(['floor', 'history', HISTORY]);
  fake.seedFile(['floor', 'history', 'registration-incarnation.json'], Buffer.from('i'));
  fake.seedFile(['floor', 'history', HISTORY, 'state.json'], Buffer.from('s0'));
  const listed = session.listFloorHistory();
  assert.deepEqual(listed.map((item) => item.name), [HISTORY]);
  assert.equal(listed[0].identity.profile, 'service-control-directory');
  assert.deepEqual(session.readFloorHistory(HISTORY, 'state.json').bytes, Buffer.from('s0'));
  assert.deepEqual(session.readFloorHistory(HISTORY, 'intent.json'), { present: false });
  assert.deepEqual(session.createFloorHistory(RESERVE), { writes: 1 });
  assert.deepEqual(session.listFloorHistory().map((item) => item.name), [HISTORY, RESERVE].sort());
  const intent = session.publishFloorHistory(RESERVE, 'intent.json', Buffer.from('i1'));
  assert.equal(intent.writes, 1);
  assert.deepEqual(session.readFloorHistory(RESERVE, 'intent.json').facts, intent.facts);
  const publish = where(fake, 'publish_service_file_atomic').at(-1);
  assert.deepEqual([publish.args[1], publish.args[3]], ['intent.json', null]);
  assert.throws(() => session.publishFloorHistory(RESERVE, 'intent.json', Buffer.from('i2')), refused({ ambiguous: false }));
  assert.equal(session.writes, 2);
});

test('readFloorBindings verifies the authoritative registration bytes against origin and live root binding', () => {
  const fake = createSuccessorStoreNative();
  const input = fake.openInput();
  const session = openLinuxSuccessorSession({ native: fake.native, ...input });
  const bindings = session.readFloorBindings();
  assert.deepEqual(bindings, {
    rootBindingFingerprint: input.origin.bindingFingerprint,
    registrationFingerprint: parseCanonicalJsonBytes(fake.bytesAt(['floor', 'store-registration.json'])).registrationFingerprint,
  });
  assert.notEqual(bindings.registrationFingerprint, input.origin.registrationSha256);
  assert.ok(Object.isFrozen(bindings));

  fake.tamper(['floor', 'store-registration.json'], Buffer.from('{}'));
  assert.throws(() => session.readFloorBindings(), refused({ ambiguous: true }));
  assert.throws(() => session.readRecord('startup'), refused({ ambiguous: true }), 'a registration mismatch makes the session unusable');
  assert.throws(() => session.close(), refused({ ambiguous: true }));
});

test('listFloorHistoryFiles returns the complete direct file listing with immutable file identities', () => {
  const { fake, session } = setup();
  fake.makeDirectory(['floor', 'history', HISTORY]);
  fake.seedFile(['floor', 'history', HISTORY, 'state.json'], Buffer.from('s'));
  fake.seedFile(['floor', 'history', HISTORY, 'intent.json'], Buffer.from('i'));
  session.listFloorHistory();
  const listing = session.listFloorHistoryFiles(HISTORY);
  assert.deepEqual(listing.map(({ name }) => name), ['intent.json', 'state.json']);
  assert.ok(listing.every(({ identity }) => identity.profile === 'service-control-file'));
  assert.ok(Object.isFrozen(listing) && listing.every(Object.isFrozen));
  const before = mark(fake);
  assert.throws(() => session.listFloorHistoryFiles(RESERVE), refused({ ambiguous: false }));
  assert.equal(fake.calls.length, before, 'unissued history names make no native call');

  fake.seedFile(['floor', 'history', HISTORY, 'extra.json'], Buffer.from('x'));
  assert.throws(() => session.listFloorHistoryFiles(HISTORY), refused({ ambiguous: false }));
});

test('floor history refuses names that were not issued, odd names and other files without a native call', () => {
  const { fake, session } = setup();
  fake.makeDirectory(['floor', 'history', HISTORY]);
  const from = mark(fake);
  assert.throws(() => session.readFloorHistory(HISTORY, 'state.json'), refused({ ambiguous: false }), 'not listed yet');
  assert.throws(() => session.publishFloorHistory(HISTORY, 'state.json', Buffer.from('x')), refused({ ambiguous: false }));
  for (const bad of ['', '../x', 'floor', `${HISTORY}x`, 'application-linux-x64-r1-bootstrap', undefined, 7]) {
    assert.throws(() => session.createFloorHistory(bad), refused({ ambiguous: false }), String(bad));
  }
  assert.equal(fake.calls.length, from);
  session.listFloorHistory();
  for (const file of ['head.json', 'state.json/', '', undefined, '../state.json']) {
    assert.throws(() => session.readFloorHistory(HISTORY, file), refused({ ambiguous: false }), String(file));
    assert.throws(() => session.publishFloorHistory(HISTORY, file, Buffer.from('x')), refused({ ambiguous: false }), String(file));
  }
  assert.equal(where(fake, 'publish_service_file_atomic').length, 0);
  fake.makeDirectory(['floor', 'history', 'surprise']);
  assert.throws(() => session.listFloorHistory(), refused({ ambiguous: false }));
});

test('a created floor history directory is opened for writing again only through its listed identity', () => {
  const { fake, session } = setup();
  session.createFloorHistory(RESERVE);
  session.publishFloorHistory(RESERVE, 'state.json', Buffer.from('s'));
  const opens = where(fake, 'open_service_directory').filter((call) => call.args[1] === RESERVE);
  assert.deepEqual(opens.map((call) => call.args[2]), ['create-new', 'write-existing']);
  assert.notEqual(opens[1].args[3], null);
  assert.ok(where(fake, 'list_service_directory').length > 0);
});

test('no native call uses a name outside the successor layout', () => {
  const { fake, session } = setup();
  session.readJournal();
  session.appendEntry(entry(2), head(2));
  const manifest = session.publishRecord('manifest:current', Buffer.from('a'), null);
  session.publishRecord('resource:current', Buffer.from('a'), null);
  session.publishRecord('startup', Buffer.from('a'), null);
  session.removeRecord('manifest:current', { bytes: Buffer.from('a'), facts: manifest.facts });
  session.publishRecord('tombstone', Buffer.from('t'), null);
  session.createFloorHistory(RESERVE);
  session.publishFloorHistory(RESERVE, 'state.json', Buffer.from('s'));
  session.readRecord('references');
  session.close();
  const directories = new Set(['transaction', 'manifest', 'reference', 'tombstone', 'floor', 'history', KEY, RESERVE]);
  const files = (n) => n === 'head.json' || /^entry-[0-9]{16}\.json$/.test(n) ||
    ['current.json', 'previous.json', 'current-resource.json', 'previous-resource.json', 'startup.json', `${KEY}.json`,
      'application-linux-x64.json', 'application-linux-x64.witness.json', 'intent.json', 'state.json'].includes(n);
  for (const call of fake.calls) {
    if (call.method === 'open_service_directory') assert.ok(directories.has(call.args[1]), call.args[1]);
    if (['read_service_file', 'publish_service_file_atomic', 'remove_service_object_exact'].includes(call.method)) {
      assert.ok(files(call.args[1]), call.args[1]);
    }
    assert.notEqual(call.args[1], 'locks');
  }
});

test('writes accumulate across calls and a failing call is counted before it throws', () => {
  const { fake, session } = setup();
  session.publishRecord('startup', Buffer.from('a'), null);
  assert.equal(session.writes, 1);
  fake.failCall('publish_service_file_atomic', 2, { code: 'SERVICE_MANUAL_CLEANUP', writes: 2, ambiguous: true });
  assert.throws(() => session.publishRecord('manifest:current', Buffer.from('b'), null), refused({ writes: 2, ambiguous: true }));
  assert.equal(session.writes, 3);
});

test('a native error without a numeric writes count is treated as ambiguous with zero writes', () => {
  const { fake, session } = setup();
  fake.failCall('read_service_file', 1, { code: 'EBADF', writes: 'many', ambiguous: undefined });
  assert.throws(() => session.readRecord('startup'), refused({ writes: 0, ambiguous: true }));
  assert.throws(() => session.readRecord('startup'), refused({ ambiguous: true }));
});

test('a native ambiguity or manual cleanup makes every later call except close refuse without touching native', () => {
  for (const code of ['SERVICE_MANUAL_CLEANUP', 'SERVICE_IO_FAILED']) {
    const { fake, session } = setup();
    fake.failCall('read_service_file', 1, { code, writes: 0, ambiguous: code === 'SERVICE_IO_FAILED' });
    assert.throws(() => session.readRecord('startup'), refused({ ambiguous: true }), code);
    const from = mark(fake);
    const calls = [() => session.readJournal(), () => session.appendEntry(entry(2), head(2)), () => session.readRecord('startup'),
      () => session.publishRecord('startup', Buffer.from('x'), null), () => session.removeRecord('startup', null),
      () => session.listFloorHistory(), () => session.createFloorHistory(RESERVE), () => session.readFloorHistory(HISTORY, 'state.json'),
      () => session.publishFloorHistory(HISTORY, 'state.json', Buffer.from('x'))];
    for (const call of calls) assert.throws(call, refused({ writes: 0, ambiguous: true }));
    assert.equal(fake.calls.length, from, 'nothing reached native');
    assert.throws(() => session.close(), refused({ ambiguous: true }), 'close reports the uncertainty');
    assert.equal(fake.openHandles(), 0, 'close still released everything');
    assert.throws(() => session.close(), refused({ ambiguous: false }));
  }
});

test('a non-ambiguous native refusal leaves the session usable', () => {
  const { fake, session } = setup();
  fake.failCall('read_service_file', 1, { code: 'SERVICE_PENDING', writes: 0, ambiguous: false });
  assert.throws(() => session.readRecord('startup'), refused({ ambiguous: false }));
  assert.deepEqual(session.readRecord('startup'), { present: false });
  assert.deepEqual(session.close(), { released: true });
});

test('a malformed native result makes the session unusable', () => {
  const cases = {
    'read facts disagree with bytes': (fake) => ({ read_service_file: (...args) => {
      const result = fake.native.read_service_file(...args);
      return result === null ? result : { ...result, facts: { ...result.facts, size: result.facts.size + 1 } };
    } }),
    'publish result extra key': (fake) => ({ publish_service_file_atomic: (...args) => ({ ...fake.native.publish_service_file_atomic(...args), extra: 1 }) }),
    'publish facts differ from bytes': (fake) => ({ publish_service_file_atomic: (...args) => {
      const result = fake.native.publish_service_file_atomic(...args);
      return { ...result, facts: { ...result.facts, sha256: 'e'.repeat(64) } };
    } }),
    'open result without handle': (fake) => ({ open_service_directory: (...args) => ({ ...fake.native.open_service_directory(...args), handle: null }) }),
    'list entry duplicated': (fake) => ({ list_service_directory: (...args) => {
      const result = fake.native.list_service_directory(...args);
      return { ...result, entries: [...result.entries, ...result.entries] };
    } }),
    'remove result not removed': (fake) => ({ remove_service_object_exact: (...args) => ({ ...fake.native.remove_service_object_exact(...args), removed: false }) }),
    'close returns a value': (fake) => ({ close_service_handle: (...args) => { fake.native.close_service_handle(...args); return 1; } }),
  };
  for (const [label, override] of Object.entries(cases)) {
    const fake = createSuccessorStoreNative();
    fake.seedFile([...MANIFEST, 'startup.json'], Buffer.from('s'));
    fake.seedFile([...MANIFEST, 'current.json'], Buffer.from('c'));
    fake.seedFile([...TX, 'head.json'], head(1));
    const native = { ...fake.native, ...override(fake) };
    const session = openLinuxSuccessorSession({ native, ...fake.openInput() });
    const operation = {
      'read facts disagree with bytes': () => session.readRecord('startup'),
      'publish result extra key': () => session.publishRecord('manifest:previous', Buffer.from('p'), null),
      'publish facts differ from bytes': () => session.publishRecord('manifest:previous', Buffer.from('p'), null),
      'open result without handle': () => session.readRecord('startup'),
      'list entry duplicated': () => session.readRecord('startup'),
      'remove result not removed': () => {
        const facts = session.readRecord('startup').facts;
        return session.removeRecord('startup', { bytes: Buffer.from('s'), facts });
      },
      'close returns a value': () => session.readRecord('startup'),
    }[label];
    if (label === 'remove result not removed') {
      session.readRecord('startup');
    }
    assert.throws(operation, refused({ ambiguous: true }), label);
    const from = mark(fake);
    assert.throws(() => session.readRecord('startup'), refused({ ambiguous: true }), label);
    assert.equal(fake.calls.length, from, label);
    assert.throws(() => session.close(), refused({ ambiguous: true }), label);
  }
});

test('a failed handle close during a call makes the session unusable', () => {
  const { fake, session } = setup();
  fake.failClose(1);
  assert.throws(() => session.readRecord('startup'), refused({ ambiguous: true }));
  const from = mark(fake);
  assert.throws(() => session.readRecord('startup'), refused({ ambiguous: true }));
  assert.equal(fake.calls.length, from);
});

test('close attempts every remaining handle once in reverse order even when one close fails, then refuses a second close', () => {
  const { fake, session } = setup();
  session.readJournal();
  const opened = fake.calls.filter((call) => call.opened).map((call) => call.opened);
  const before = where(fake, 'close_service_handle').length;
  fake.failClose(before + 2);
  assert.throws(() => session.close(), refused({ writes: 0, ambiguous: true }));
  const closes = where(fake, 'close_service_handle').slice(before).map((call) => call.args[0]);
  assert.deepEqual(closes.length, 4);
  assert.deepEqual(closes.at(-1), opened.find((handle) => fake.nameOf(session.control) === handle));
  const all = where(fake, 'close_service_handle').map((call) => call.args[0]);
  assert.equal(new Set(all).size, all.length);
  assert.throws(() => session.close(), refused({ ambiguous: false }));
  assert.equal(where(fake, 'close_service_handle').length, before + 4);
});

test('a refused call of a closed session reaches no native method', () => {
  const { fake, session } = setup();
  session.close();
  const from = mark(fake);
  assert.throws(() => session.readJournal(), refused({ writes: 0, ambiguous: false }));
  assert.throws(() => session.readRecord('startup'), refused({ writes: 0, ambiguous: false }));
  assert.equal(fake.calls.length, from);
});

test('the fake itself refuses calls once any lock is gone and models the allow-lists', () => {
  const { fake, session } = setup();
  const native = fake.native;
  const root = session.control;
  assert.throws(() => native.publish_service_file_atomic(root, 'head.json', Buffer.from('x'), null, session.locks.artifact), { code: 'SERVICE_INVALID' });
  assert.throws(() => native.open_service_directory(root, 'locks', 'read-existing', fake.openInput().origin.history, null), { code: 'SERVICE_INVALID' });
  assert.throws(() => native.remove_service_object_exact(root, 'x', null, session.locks.artifact), { code: 'SERVICE_INVALID' });
  session.close();
  assert.throws(() => native.read_service_file(root, 'x', 1), { code: 'SERVICE_INVALID' });
});

test('open refuses a native surface that is not an object and an origin incarnation or locks that are not exact', () => {
  const fake = createSuccessorStoreNative();
  const input = fake.openInput();
  for (const bad of [null, 'native']) assert.throws(() => openLinuxSuccessorSession({ ...input, native: bad }), refused({ ambiguous: false }));
  assert.throws(() => openLinuxSuccessorSession({ native: fake.native, ...input, origin: { ...input.origin, incarnation: null } }), refused({ ambiguous: false }));
  assert.throws(() => openLinuxSuccessorSession({ native: fake.native, ...input, locks: { ...input.locks, extra: input.locks.artifact } }), refused({ ambiguous: false }));
  assert.equal(fake.calls.length, 0);
});

test('a malformed native result is refused as ambiguous at open, acquire, open_service_directory, list and read', () => {
  const shapes = {
    open: (fake) => ({ open_successor_control: (...a) => ({ ...fake.native.open_successor_control(...a), extra: 1 }) }),
    'root identity': (fake) => ({ open_successor_control: (...a) => {
      const r = fake.native.open_successor_control(...a);
      return { ...r, rootBinding: { ...r.rootBinding, directoryIdentities: { ...r.rootBinding.directoryIdentities, floor: { bad: 1 } } } };
    } }),
    acquire: (fake) => ({ acquire_successor_lock: (...a) => ({ ...fake.native.acquire_successor_lock(...a), extra: 1 }) }),
    directory: (fake) => ({ open_service_directory: (...a) => ({ ...fake.native.open_service_directory(...a), extra: 1 }) }),
    list: (fake) => ({ list_service_directory: (...a) => ({ ...fake.native.list_service_directory(...a), extra: 1 }) }),
    'list writes': (fake) => ({ list_service_directory: (...a) => ({ ...fake.native.list_service_directory(...a), writes: 1 }) }),
    read: (fake) => ({ read_service_file: (...a) => {
      const r = fake.native.read_service_file(...a);
      return r === null ? r : { ...r, extra: 1 };
    } }),
  };
  for (const [label, make] of Object.entries(shapes)) {
    const fake = createSuccessorStoreNative();
    fake.seedFile([...MANIFEST, 'startup.json'], Buffer.from('s'));
    const native = { ...fake.native, ...make(fake) };
    let session;
    try { session = openLinuxSuccessorSession({ native, ...fake.openInput() }); } catch (error) {
      refused({ ambiguous: true })(error);
      assert.equal(fake.openHandles(), 0, label);
      continue;
    }
    assert.throws(() => session.readRecord('startup'), refused({ ambiguous: true }), label);
    assert.throws(() => session.readRecord('startup'), refused({ writes: 0, ambiguous: true }), label);
  }
});

test('a missing, wrong-kind or vanished directory is refused before any native call that would use it', () => {
  const noNull = (fake) => assert.ok(fake.calls.every((call) => call.args[0] !== null && call.args[0] !== undefined));
  const bare = createSuccessorStoreNative({ layout: false });
  const session = openLinuxSuccessorSession({ native: bare.native, ...bare.openInput() });
  assert.throws(() => session.readRecord('startup'), refused({ writes: 0, ambiguous: false }), 'namespace not in the root binding');
  assert.throws(() => session.listFloorHistory(), refused({ ambiguous: false }));
  noNull(bare);
  assert.equal(where(bare, 'open_service_directory').length, 0);

  const floorOnly = createSuccessorStoreNative({ layout: false });
  floorOnly.makeDirectory(['floor']);
  const withFloor = openLinuxSuccessorSession({ native: floorOnly.native, ...floorOnly.openInput() });
  assert.throws(() => withFloor.listFloorHistory(), refused({ ambiguous: false }));
  assert.throws(() => withFloor.createFloorHistory(RESERVE), refused({ ambiguous: false }));
  noNull(floorOnly);
  assert.equal(where(floorOnly, 'open_service_directory').filter((call) => call.args[1] === 'history').length, 0);

  const file = createSuccessorStoreNative({ layout: false });
  file.makeDirectory(['manifest']);
  file.seedFile(['manifest', KEY], Buffer.from('not a directory'));
  const odd = openLinuxSuccessorSession({ native: file.native, ...file.openInput() });
  assert.throws(() => odd.readRecord('startup'), refused({ ambiguous: false }));
  assert.equal(where(file, 'open_service_directory').filter((call) => call.args[1] === KEY).length, 0);

  const tx = createSuccessorStoreNative({ layout: false });
  tx.makeDirectory(['transaction']);
  const noKey = openLinuxSuccessorSession({ native: tx.native, ...tx.openInput() });
  assert.throws(() => noKey.readJournal(), refused({ ambiguous: false }));
  noNull(tx);

  const manifest = createSuccessorStoreNative({ layout: false });
  manifest.makeDirectory(['manifest']);
  const gone = openLinuxSuccessorSession({ native: manifest.native, ...manifest.openInput() });
  const created = { bytes: Buffer.from('x'), facts: { kind: 'linux-file-v1', device: '1', inode: '1', size: 1, sha256: createHash('sha256').update('x').digest('hex'), mode: 1, owner: '0', securitySha256: 'a'.repeat(64) } };
  assert.throws(() => gone.publishRecord('startup', Buffer.from('x'), null), refused({ ambiguous: false }));
  assert.throws(() => gone.removeRecord('startup', created), refused({ ambiguous: false }));
  noNull(manifest);
  assert.equal(where(manifest, 'publish_service_file_atomic').length + where(manifest, 'remove_service_object_exact').length, 0);

  const issued = setup();
  issued.fake.makeDirectory(['floor', 'history', HISTORY]);
  issued.session.listFloorHistory();
  issued.fake.removePath(['floor', 'history', HISTORY]);
  assert.throws(() => issued.session.readFloorHistory(HISTORY, 'state.json'), refused({ ambiguous: false }));
  issued.fake.seedFile(['floor', 'history', HISTORY], Buffer.from('file now'));
  assert.throws(() => issued.session.readFloorHistory(HISTORY, 'state.json'), refused({ ambiguous: false }));
  noNull(issued.fake);
  assert.equal(where(issued.fake, 'open_service_directory').filter((call) => call.args[1] === HISTORY).length, 0);
});

test('floor history and record inputs are refused before any native call', () => {
  const { fake, session } = setup();
  fake.makeDirectory(['floor', 'history', HISTORY]);
  session.listFloorHistory();
  const from = mark(fake);
  assert.throws(() => session.readFloorHistory(HISTORY), refused({ ambiguous: false }));
  assert.throws(() => session.publishFloorHistory(HISTORY, 'state.json', Buffer.alloc(0)), refused({ ambiguous: false }));
  assert.throws(() => session.publishFloorHistory(HISTORY, undefined, Buffer.from('x')), refused({ ambiguous: false }));
  assert.throws(() => session.publishRecord('startup', Buffer.alloc(0), null), refused({ ambiguous: false }));
  assert.throws(() => session.publishRecord('startup', 'text', null), refused({ ambiguous: false }));
  assert.equal(fake.calls.length, from);
});

test('readJournal refuses a gap whose entry count looks right', () => {
  const pendingGap = setup({ headSequence: 1, entries: 1 });
  pendingGap.fake.seedFile([...TX, name(3)], entry(3));
  assert.throws(() => pendingGap.session.readJournal(), refused({ ambiguous: false }));
  const middle = setup({ headSequence: 2, entries: 1 });
  middle.fake.seedFile([...TX, name(3)], entry(3));
  middle.fake.seedFile([...TX, name(4)], entry(4));
  assert.throws(() => middle.session.readJournal(), refused({ ambiguous: false }));
  const named = setup({ headSequence: 1, entries: 1 });
  named.fake.seedFile([...TX, 'entry-0000000000000002.json.bak'], entry(2));
  assert.throws(() => named.session.readJournal(), refused({ ambiguous: false }));
  assert.equal(where(named.fake, 'read_service_file').length, 0, 'an unknown name is refused before any file is read');
});

test('a file that vanishes between listing and reading is ambiguous and refuses everything after', () => {
  for (const vanish of ['head.json', name(1)]) {
    const fake = createSuccessorStoreNative();
    fake.seedFile([...TX, 'head.json'], head(1));
    fake.seedFile([...TX, name(1)], entry(1));
    const seen = [];
    const wrapped = openLinuxSuccessorSession({ native: { ...fake.native, read_service_file: (parent, file, max) => {
      seen.push(file);
      return file === vanish ? null : fake.native.read_service_file(parent, file, max);
    } }, ...fake.openInput() });
    assert.throws(() => wrapped.readJournal(), refused({ ambiguous: true }), vanish);
    assert.throws(() => wrapped.readJournal(), refused({ writes: 0, ambiguous: true }));
  }
});

test('appendEntry refuses a pending entry even when the files would otherwise match', () => {
  const { fake, session } = setup({ headSequence: 1, entries: 2 });
  session.readJournal();
  assert.throws(() => session.appendEntry(entry(3), head(2)), refused({ writes: 0, ambiguous: false }));
  assert.equal(where(fake, 'publish_service_file_atomic').length, 0);
  assert.equal(where(fake, 'list_service_directory').length, 2, 'refused before any listing of the append');
});
