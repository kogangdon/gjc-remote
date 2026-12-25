import assert from 'node:assert/strict';
import test from 'node:test';
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import {
  createLinuxSuccessorObserverStore, exportLinuxSuccessorObserverEvidence,
} from '../linux-successor-observer-store.mjs';
import { linuxSuccessorEvidenceDigest } from '../linux-successor-evidence.mjs';

const CODE = 'LINUX_SUCCESSOR_OBSERVER_STORE_REFUSED';
const ZERO = '0'.repeat(64);
const STORE_DIRECTORY = process.env.GJC_SUCCESSOR_OBSERVER_STORE_TEST_DIRECTORY;
const CAS_DIRECTORY = process.env.GJC_SUCCESSOR_OBSERVER_STORE_CAS_TEST_DIRECTORY;
const RECORD_DIRECTORY = process.env.GJC_SUCCESSOR_OBSERVER_STORE_RECORD_TEST_DIRECTORY;
const HEAD_DIRECTORY = process.env.GJC_SUCCESSOR_OBSERVER_STORE_HEAD_TEST_DIRECTORY;

function appendNext(store, index, previous) {
  const record = { index, previous, kind: 'store-test', value: `record ${index}` };
  const head = linuxSuccessorEvidenceDigest(record);
  store.append(record, { previousHeadSha256: previous, proposedHeadSha256: head });
  return head;
}

function unusedDirectory(t, directory) {
  if (!directory || process.platform !== 'linux' || process.arch !== 'x64') {
    t.skip('requires an explicitly provisioned Linux x64 private-mount fixture');
    return false;
  }
  if (process.getuid?.() === 0 || process.getuid?.() !== process.geteuid?.()) {
    t.skip('requires the dedicated unprivileged observer UID');
    return false;
  }
  if (readdirSync(directory).length !== 0) {
    t.skip('fixture is not empty; tests never clear an evidence directory');
    return false;
  }
  return true;
}

test('unsupported hosts reject the Linux-only store without filesystem access', {
  skip: process.platform === 'linux' && process.arch === 'x64',
}, () => {
  assert.throws(() => createLinuxSuccessorObserverStore({ directory: 'not-a-linux-path' }), { code: CODE });
});

test('stores canonical records durably and exports the independently persisted head', t => {
  if (!unusedDirectory(t, STORE_DIRECTORY)) return;
  const store = createLinuxSuccessorObserverStore({ directory: STORE_DIRECTORY });
  const first = { index: 0, previous: ZERO, kind: 'store-test', value: 'first' };
  const firstHead = linuxSuccessorEvidenceDigest(first);

  assert.equal(store.headSha256, ZERO);
  assert.deepEqual(store.append(first, {
    previousHeadSha256: ZERO,
    proposedHeadSha256: firstHead,
  }), { previousHeadSha256: ZERO, headSha256: firstHead, durable: true });
  assert.deepEqual(store.readChain(), [first]);
  assert.equal(store.headSha256, firstHead);
  store.close();
  assert.deepEqual(exportLinuxSuccessorObserverEvidence({ directory: STORE_DIRECTORY }), {
    records: [first], headSha256: firstHead,
  });
  assert.throws(() => createLinuxSuccessorObserverStore({ directory: STORE_DIRECTORY }), { code: CODE });
});

test('a changed earlier record is caught by the full read, not by the next append', t => {
  if (!unusedDirectory(t, RECORD_DIRECTORY)) return;
  const store = createLinuxSuccessorObserverStore({ directory: RECORD_DIRECTORY });
  const second = appendNext(store, 1, appendNext(store, 0, ZERO));
  const path = `${RECORD_DIRECTORY}/record-0000000000000000.json`;
  writeFileSync(path, readFileSync(path, 'utf8').replace('record 0', 'record X'));
  appendNext(store, 2, second);
  assert.throws(() => store.readChain(), { code: CODE });
  assert.equal(store.failed, true);
  assert.throws(() => store.close(), { code: CODE });
});

test('a changed stored head is caught by the next append', t => {
  if (!unusedDirectory(t, HEAD_DIRECTORY)) return;
  const store = createLinuxSuccessorObserverStore({ directory: HEAD_DIRECTORY });
  const first = appendNext(store, 0, ZERO);
  writeFileSync(`${HEAD_DIRECTORY}/head.sha256`, `${'a'.repeat(64)}\n`);
  assert.throws(() => appendNext(store, 1, first), { code: CODE });
  assert.equal(store.failed, true);
  assert.throws(() => store.close(), { code: CODE });
});

test('stale head CAS poisons the writer and refuses every later append', t => {
  if (!unusedDirectory(t, CAS_DIRECTORY)) return;
  const store = createLinuxSuccessorObserverStore({ directory: CAS_DIRECTORY });
  const first = { index: 0, previous: ZERO, kind: 'store-test', value: 'first' };
  const firstHead = linuxSuccessorEvidenceDigest(first);
  store.append(first, { previousHeadSha256: ZERO, proposedHeadSha256: firstHead });

  const second = { index: 1, previous: firstHead, kind: 'store-test', value: 'second' };
  const secondHead = linuxSuccessorEvidenceDigest(second);
  assert.throws(() => store.append(second, {
    previousHeadSha256: ZERO,
    proposedHeadSha256: secondHead,
  }), { code: CODE });
  assert.equal(store.failed, true);
  assert.throws(() => store.append(second, {
    previousHeadSha256: firstHead,
    proposedHeadSha256: secondHead,
  }), { code: CODE });
  assert.throws(() => exportLinuxSuccessorObserverEvidence({ directory: CAS_DIRECTORY }), { code: CODE });
  assert.throws(() => store.close(), { code: CODE });
});
