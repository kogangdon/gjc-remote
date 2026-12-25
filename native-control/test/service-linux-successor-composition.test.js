import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';
import test from 'node:test';
import { FIRST_INSTALL_ARCHIVE, FIRST_INSTALL_MANIFEST } from '../src/service-linux-install-candidate.js';
import { createSuccessorLeaseTrustFixture } from '../test-fixtures/successor-lease-trust.mjs';

// The guest runs the production modules in their own module graph. Only three
// things differ there: the two public G1 pins name the synthetic release, the
// signed source reader hands out the synthetic releases, and the publication
// reader is the production one bound to the synthetic signing trust.
const trust = await createSuccessorLeaseTrustFixture();
test.after(() => trust.dispose());
const TRUST = 'gjc.successor-guest.trust';
globalThis[Symbol.for(TRUST)] = trust;
const root = new URL('../../', import.meta.url).href;
const suffix = `?release=${trust.original.binding.manifestFingerprint}`;
const replaced = {
  'native-control/src/service-linux-successor-source.js': `
    const trust = globalThis[Symbol.for('${TRUST}')];
    const release = (generation) => generation === 1 ? trust.original : trust.successor;
    export const inspectLinuxSuccessorSource = async (generation) => release(generation).candidate;
    export async function openLinuxSuccessorSource(generation) {
      const { candidate, payloads } = release(generation);
      return Object.freeze({ candidate, async close() {}, async consume(onFile) {
        for (const entry of candidate.inspection.files) {
          const bytes = payloads.get(entry.path);
          await onFile(entry, (async function* () {
            for (let at = 0; at < bytes.length; at += 65536) yield bytes.subarray(at, at + 65536);
          })());
        }
      } });
    }`,
  'native-control/src/service-linux-successor-publication.js':
    `export const { inspectLinuxSuccessorPublication } = globalThis[Symbol.for('${TRUST}')];`,
};
const hooks = registerHooks({
  resolve(specifier, context, next) {
    const resolved = next(specifier, context);
    return context.parentURL?.endsWith(suffix) && !resolved.url.includes('?') &&
      ['native-control/', 'scripts/'].some((directory) => resolved.url.startsWith(root + directory))
      ? { ...resolved, url: resolved.url + suffix } : resolved;
  },
  load(url, context, next) {
    if (!url.endsWith(suffix)) return next(url, context);
    const source = replaced[url.slice(root.length, -suffix.length)];
    if (source !== undefined) return { format: 'module', shortCircuit: true, source };
    const loaded = next(url, context);
    return { ...loaded, source: loaded.source.toString()
      .replaceAll(FIRST_INSTALL_MANIFEST, trust.original.binding.manifestFingerprint)
      .replaceAll(FIRST_INSTALL_ARCHIVE, trust.original.binding.artifactFingerprint) };
  },
});
const { createSuccessorGuest } = await import(`../test-fixtures/successor-guest.mjs${suffix}`);
hooks.deregister();

const ORIGINAL = trust.original.binding.manifestFingerprint;
const SUCCESSOR = trust.successor.binding.manifestFingerprint;
const REMOVE = ['daemon-reload', 'stop', 'daemon-reload'];
const REPLACE = ['daemon-reload', 'stop', 'daemon-reload', 'start', 'daemon-reload', 'daemon-reload'];
const STALE = { code: 'SERVICE_STALE', writes: 0, ambiguous: false };
const planned = (error) => error.code === 'SERVICE_PENDING' && error.ambiguous === false && error.writes > 0;

function assertRemoved(guest) {
  assert.deepEqual(guest.namesAt('manifest'), []);
  assert.deepEqual(guest.namesAt('tombstone'), ['current.json']);
  const { current, previous, provisional } = guest.references();
  assert.deepEqual([current, previous, provisional], [null, null, null]);
  for (const kind of ['daemon-dropin', 'daemon-dropin-directory', 'enablement-link']) {
    assert.ok(['absent', 'parent-absent'].includes(guest.units.snapshot(kind).state), kind);
  }
}

function assertVerified(guest, journal, epochs) {
  const verified = guest.verify();
  assert.deepEqual(verified.journal, { scope: 'offline-consistency', pending: false, committed: true, ...journal });
  assert.equal(verified.evidence.consistent, true);
  const { stops } = verified.evidence;
  assert.deepEqual([verified.evidence.epochs, verified.evidence.retirements], [epochs, stops]);
  // Every stop is announced, recorded and retired exactly once, also across a recovery.
  assert.equal(guest.registry.stops.length, stops);
  assert.equal(guest.registry.retirements.length, stops);
  assert.equal(guest.requests.filter((name) => name === 'recordStop').length, stops);
  assert.equal(guest.openHandles(), 0);
}

test('S2: a direct uninstall after G1', async (t) => {
  const guest = await createSuccessorGuest(t, { trust, operations: ['uninstall'] });
  const result = await guest.transact('uninstall');
  assert.deepEqual([result.operation, result.serviceGeneration], ['uninstall', 2]);
  assert.deepEqual(guest.commands, REMOVE);
  assertRemoved(guest);
  assertVerified(guest, { generation: 2, floor: 15, removed: true }, 1);
});

test('S1a: an update that stops at R1, its recovery, a rollback and an uninstall', async (t) => {
  const guest = await createSuccessorGuest(t, { trust, operations: ['update', 'rollback', 'uninstall'] });
  await assert.rejects(guest.transact('update', 'R1'), planned);
  // The daemon still runs the original release; nothing was sent to the manager.
  assert.deepEqual(guest.commands, []);
  assert.equal(guest.manifest(), ORIGINAL);
  await guest.transact('recover');
  assert.deepEqual(guest.commands, REPLACE);
  assert.equal(guest.manifest(), SUCCESSOR);
  const result = await guest.transact('rollback');
  assert.deepEqual([result.operation, result.serviceGeneration], ['rollback', 3]);
  assert.deepEqual(guest.commands, [...REPLACE, ...REPLACE]);
  assert.equal(guest.manifest(), ORIGINAL);
  await guest.transact('uninstall');
  assert.deepEqual(guest.commands, [...REPLACE, ...REPLACE, ...REMOVE]);
  assertRemoved(guest);
  assertVerified(guest, { generation: 4, floor: 16, removed: true }, 3);
});

test('S1b: an update that stops at R2 and its recovery, without a second stop', async (t) => {
  const guest = await createSuccessorGuest(t, { trust, operations: ['update', 'rollback'] });
  await assert.rejects(guest.transact('update', 'R2'), planned);
  assert.deepEqual(guest.commands, ['daemon-reload', 'stop']);
  await guest.transact('recover');
  assert.deepEqual(guest.commands, REPLACE);
  assert.equal(guest.manifest(), SUCCESSOR);
  assertVerified(guest, { generation: 2, floor: 16, removed: false }, 2);
  // A rollback names the release that it returns to.
  await assert.rejects(guest.transact('rollback', 'none', { stale: { predecessorManifestFingerprint: SUCCESSOR } }), STALE);
  assert.deepEqual(guest.commands, REPLACE);
  assertVerified(guest, { generation: 2, floor: 16, removed: false }, 2);
});

test('a request made for another installed state is refused before any write', async (t) => {
  for (const [operation, stale] of [
    ['uninstall', { serviceGeneration: 2 }], ['uninstall', { resourceProof: 'e'.repeat(64) }],
    ['uninstall', { currentManifestFingerprint: 'e'.repeat(64) }], ['uninstall', { applicationSequenceFloor: 16 }],
    ['update', { applicationSequenceFloor: 14 }], ['update', { applicationSequenceFloor: undefined }],
  ]) {
    const guest = await createSuccessorGuest(t, { trust, operations: [operation] });
    const before = guest.namesAt('transaction');
    await assert.rejects(guest.transact(operation, operation === 'update' ? 'R1' : 'none', { stale }), STALE, JSON.stringify(stale));
    assert.deepEqual(guest.commands, []);
    assert.deepEqual(guest.namesAt('transaction'), before);
    assert.equal(guest.openHandles(), 0);
  }
});

test('a planned stop or refusal whose lock was not released is unknown, with its code and writes kept', async (t) => {
  const outcome = async (stopPoint, options) => {
    const guest = await createSuccessorGuest(t, { trust, operations: ['update'] });
    let failure;
    await assert.rejects(guest.transact('update', stopPoint, options), (error) => { failure = error; return true; });
    return { code: failure.code, writes: failure.writes, ambiguous: failure.ambiguous };
  };
  for (const [stopPoint, options] of [['R1', {}], ['R2', {}], ['R1', { stale: { applicationSequenceFloor: 14 } }]]) {
    const released = await outcome(stopPoint, options);
    assert.equal(released.ambiguous, false);
    assert.deepEqual(await outcome(stopPoint, { ...options, lockStuck: true }), { ...released, ambiguous: true });
  }
});

test('a stop command that ran and failed counts as one more write than one that never ran', async (t) => {
  const outcome = async (stopResult) => {
    const guest = await createSuccessorGuest(t, { trust, operations: ['uninstall'] });
    let failure;
    await assert.rejects(guest.transact('uninstall', 'none', { stopResult }), (error) => { failure = error; return true; });
    assert.deepEqual(guest.commands, ['daemon-reload', 'stop']);
    assert.equal(failure.ambiguous, true);
    return failure.writes;
  };
  const neverRan = await outcome({ pid: 0, status: null, signal: null, stdout: null, stderr: null,
    error: Object.assign(new Error('spawn'), { code: 'ENOENT' }) });
  assert.ok(neverRan > 0);
  assert.equal(await outcome({ pid: 99, status: 1, signal: null, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0) }), neverRan + 1);
});

test('a committed transaction whose journal was not kept is reported as unknown with its writes', async (t) => {
  const guest = await createSuccessorGuest(t, { trust, operations: ['uninstall'] });
  await assert.rejects(guest.transact('uninstall', 'none', { keep() { throw new Error('disk'); } }),
    (error) => error.code === 'SERVICE_PENDING' && error.ambiguous === true && error.writes > 0);
  assertRemoved(guest);
  assert.equal(guest.openHandles(), 0);
});
