import assert from 'node:assert/strict';
import test from 'node:test';
import { exerciseSuccessorJournal } from '../test-fixtures/linux-successor-journal.mjs';

test('successor journal fixture requires an explicit per-entry fence provider', () => {
  assert.throws(() => exerciseSuccessorJournal(null, null), {
    name: 'TypeError',
    message: 'fixture: fenceHeadSha256 callback is required',
  });
  assert.throws(() => exerciseSuccessorJournal(null, null, { fenceHeadSha256: 'not-a-provider' }), {
    name: 'TypeError',
    message: 'fixture: fenceHeadSha256 callback is required',
  });
});
