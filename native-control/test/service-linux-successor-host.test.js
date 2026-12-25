import assert from 'node:assert/strict';
import test from 'node:test';
import { canonicalJsonBytes, canonicalJsonHash, parseCanonicalJsonBytes } from '../../shared/strict-json.js';
import { collectLinuxSuccessorAnchor } from '../../scripts/collect-linux-successor-anchor.mjs';
import { createSuccessorEvidenceFenceProvider } from '../../scripts/test-fixtures/linux-successor-evidence.mjs';
import { exerciseSuccessorJournal } from '../../scripts/test-fixtures/linux-successor-journal.mjs';
import { linuxSuccessorEvidenceDigest } from '../../scripts/linux-successor-evidence.mjs';
import { firstInstallReportFixture } from '../test-fixtures/successor-floor.mjs';
import { createLinuxSuccessorExecutionHost } from '../src/service-linux-successor-host.js';

const LIMITS = { maxBytes: 16 << 20, maxDepth: 48, maxNodes: 500000 };
const UPDATE_ACTIONS = Object.freeze(['reserve', 'publish-release', 'commit-floor', 'verify-publications', 'protect-provisional',
  'unlink-enable', 'suppress-old', 'reload-old', 'stop-old', 'prove-quiescence', 'publish-trial', 'reload-trial',
  'start-trial', 'observe-startup', 'arm-restart', 'reload-restart', 'enable', 'reload-enabled',
  'retain-old-resource', 'retain-old-manifest', 'publish-current-resource', 'publish-current-manifest', 'promote-references']);
const encode = (value) => canonicalJsonBytes(value, LIMITS);
const hash = (value) => canonicalJsonHash(value, LIMITS);
const frozen = (fn) => Object.freeze(fn);

let fixture;
let evidence;
let allEntries;
test.before(async (t) => {
  fixture = await firstInstallReportFixture(t);
  const snapshot = fixture.documents['protected-running.json'].before;
  const provider = createSuccessorEvidenceFenceProvider();
  const documents = exerciseSuccessorJournal(snapshot, fixture.candidate, { fenceHeadSha256: provider.fenceHeadSha256 });
  evidence = provider.finish(documents);
  allEntries = JSON.parse(evidence.documents.full[0].toString()).entries;
});

function initialJournal() {
  const full = JSON.parse(evidence.documents.full[0].toString());
  const head = full.anchor.snapshot.records.journalHead.value;
  const document = encode({ anchor: full.anchor, entries: [], head });
  const retained = encode({ anchorFingerprint: hash(full.anchor), headFingerprint: head.headFingerprint,
    pendingFingerprint: null });
  return { document, retained };
}

function updatePlan() {
  const prepared = allEntries.find((entry) => entry.operation === 'update' && entry.action === 'prepared');
  return {
    transactionId: prepared.transactionId,
    transactionNonce: prepared.transactionNonce,
    authorityFingerprint: prepared.plan.authorityFingerprint,
    candidate: {
      applicationManifestFingerprint: prepared.plan.candidate.applicationManifestFingerprint,
      releaseTreeFingerprint: prepared.plan.candidate.releaseTreeFingerprint,
      compatibilityFingerprint: prepared.plan.candidate.compatibilityFingerprint,
    },
    suppressedCandidate: prepared.plan.suppressedCandidate,
    afterResource: prepared.plan.afterResource,
  };
}

function rowFor(step, entries = allEntries) {
  const found = entries.find((entry) => entry.operation === step.operation &&
    entry.serviceGeneration === step.serviceGeneration && entry.transactionId === step.transactionId &&
    entry.transactionNonce === step.transactionNonce && entry.ordinal === step.ordinal &&
    entry.action === step.action && entry.substep === step.substep);
  assert.ok(found, `missing fixture step ${step.action}/${step.substep}/${step.ordinal}`);
  return found;
}

function updateEffects(events = [], entries = allEntries) {
  return Object.freeze(Object.fromEntries(UPDATE_ACTIONS.map((action) => [action, frozen(async ({ step, session }) => {
    assert.equal(session.readJournal, undefined);
    assert.equal(session.appendEntry, undefined);
    assert.equal(session.close, undefined);
    events.push(`effect:${action}`);
    return Object.freeze({ evidence: rowFor(step, entries).evidence, writes: 0, ambiguous: false });
  })])));
}

// An error as the step effects and the locked session throw it: it counts only its own writes.
const refused = (writes) => Object.assign(new Error('refused'), { code: 'SERVICE_TEST_REFUSED', writes, ambiguous: false });
const outcomeOf = ({ code, writes, ambiguous }) => ({ code, writes, ambiguous });

function failingEffect(effects, action, writes) {
  return Object.freeze({ ...effects, [action]: frozen(async () => { throw refused(writes); }) });
}

function makeSession(initial, events = [], { tamperFirst = false, mismatchReread = false, refuseAppendAfter = Infinity } = {}) {
  const state = { document: Buffer.from(initial.document), retained: Buffer.from(initial.retained), appends: 0 };
  const session = Object.freeze({
    readJournal() {
      events.push('read');
      const document = parseCanonicalJsonBytes(state.document, LIMITS);
      const values = [...document.anchor.snapshot.journalEntries.map((entry) => entry.value), ...document.entries];
      const entries = values.map((value, index) => ({ sequence: index + 1, bytes: encode(value), facts: {} }));
      if (tamperFirst && entries.length > 0) entries[0].bytes = Buffer.from('tampered');
      const headBytes = encode(document.head);
      if (mismatchReread && state.appends > 0) headBytes[0] ^= 1;
      return Object.freeze({ head: Object.freeze({ bytes: headBytes, facts: {} }),
        entries: Object.freeze(entries.map((entry) => Object.freeze(entry))), pending: null });
    },
    appendEntry(entryBytes, headBytes) {
      if (state.appends >= refuseAppendAfter) throw refused(1);
      events.push('entry');
      const document = parseCanonicalJsonBytes(state.document, LIMITS);
      const entry = parseCanonicalJsonBytes(entryBytes, LIMITS);
      const head = parseCanonicalJsonBytes(headBytes, LIMITS);
      events.push('head');
      state.document = encode({ anchor: document.anchor, entries: [...document.entries, entry], head });
      const retained = parseCanonicalJsonBytes(state.retained, LIMITS);
      state.retained = encode({ ...retained, headFingerprint: head.headFingerprint, pendingFingerprint: null });
      state.appends += 1;
      return Object.freeze({ sequence: document.anchor.snapshot.journalEntries.length + document.entries.length + 1,
        writes: 2 });
    },
  });
  return { session, state };
}

const sealed = ({ point, headFingerprint }) => ({ point, headFingerprint, headSha256: 'c'.repeat(64), durable: true });

function ordinaryHost({ stopPoint = 'none', start = initialJournal(), events = [], sessionOptions = {},
  checkpoint = sealed, effects = updateEffects(events) } = {}) {
  const { session, state } = makeSession(start, events, sessionOptions);
  const plan = updatePlan();
  const host = createLinuxSuccessorExecutionHost({
    operation: 'update',
    withSession: frozen(async (_context, callback) => callback(session)),
    readJournalState: frozen(async () => ({ document: Buffer.from(state.document), retained: Buffer.from(state.retained) })),
    delegation: frozen(async () => Object.freeze({ authorityFingerprint: plan.authorityFingerprint, stopPoint })),
    preparePlan: frozen(async () => plan),
    fence: frozen(async ({ step }) => {
      events.push('fence');
      return rowFor(step).fenceHeadSha256;
    }),
    effects,
    checkpoint: frozen(async (context) => {
      events.push('checkpoint');
      assert.equal(context.session.appendEntry, undefined);
      assert.equal(context.headFingerprint, parseCanonicalJsonBytes(state.document, LIMITS).head.headFingerprint);
      return checkpoint(context);
    }),
  });
  return { host, session, state, events };
}

function recoveryBoundary(point) {
  const snapshot = fixture.documents['protected-running.json'].before;
  const mode = point.toLowerCase();
  const [document, retained] = evidence.documents[mode];
  const { records: fixedRecords, headSha256: fixedHeadSha256 } = evidence.fenceRecordsByScenario[`${mode}Checkpoint`];
  const complete = evidence.fenceRecordsByScenario[mode];
  const handoverIndex = complete.records.findIndex((record) => record.kind === 'handover');
  const growingRecords = complete.records.slice(0, handoverIndex);
  const marker = fixedRecords.find((record) => record.kind === 'checkpoint');
  const stop = growingRecords.find((record) => record.kind === 'registry-stop');
  const parsed = JSON.parse(document.toString());
  const last = parsed.entries.at(-1);
  const original = { ...marker.transaction, anchorFingerprint: last.anchorFingerprint, stopPoint: point };
  const request = { schemaVersion: 1, target: { component: 'daemon', hostId: 'gjc-first-install-daemon' },
    roles: parsed.anchor.installation.roles, acceptServiceDisruption: true,
    expected: { transactionId: last.transactionId, journalFingerprint: last.transactionFingerprint } };
  const control = { head: { bytes: encode(parsed.head) }, pending: null,
    entries: [...parsed.anchor.snapshot.journalEntries.map((entry) => entry.value), ...parsed.entries]
      .map((value, index) => ({ sequence: index + 1, bytes: encode(value) })) };
  const checkpoint = { point, journal: { document, retained }, fenceHeadSha256: marker.fenceHeadSha256,
    predecessor: marker.predecessor };
  const g1 = collectLinuxSuccessorAnchor({
    expected: { machineId: 'b'.repeat(32), bootId: snapshot.bootId, collectorSha256: snapshot.actor.codeSha256,
      startupWitnessSha256: hash(fixture.documents['startup-witness.json']) },
    snapshotBytes: encode(snapshot),
    startupWitnessBytes: encode(fixture.documents['startup-witness.json']),
    sampleBytes: encode(fixedRecords[0]), excerptBytes: encode(fixedRecords[1]),
    g1Clock: { monotonicNs: fixedRecords[2].monotonicNs, monotonicAfterNs: fixedRecords[2].monotonicAfterNs,
      boottimeNs: fixedRecords[2].boottimeNs },
  });
  const fixedPrefix = { machine: parsed.anchor.machine, boot: parsed.anchor.boot, sampler: fixedRecords[0].sampler,
    checkpoint, verifiedG1MarkerSha256: g1.proposedG1RecordSha256, originalDelegationBytes: encode(original),
    requestBytes: encode(request), control, records: fixedRecords, headSha256: fixedHeadSha256 };
  const growingEvidence = { records: growingRecords, headSha256: linuxSuccessorEvidenceDigest(growingRecords.at(-1)),
    journal: { document, retained }, recoveryDelegationSha256: null };
  const input = { fixedPrefix, growingEvidence,
    observerStop: stop ? { request: stop.request, response: stop.response } : null };
  return { input, request, document, retained };
}

function recoveryHost(point, events = [], { failCommit = false, refuseReadAfterHandover = false, failAction = null } = {}) {
  const boundary = recoveryBoundary(point);
  const continuation = JSON.parse(evidence.documents[`${point.toLowerCase()}Full`][0]).entries;
  const { session, state } = makeSession({ document: boundary.document, retained: boundary.retained }, events);
  const handover = ({ expectedRetirementFenceSha256 }) => expectedRetirementFenceSha256 === undefined
    ? boundary.input : { ...boundary.input, expectedRetirementFenceSha256 };
  const host = createLinuxSuccessorExecutionHost({
    operation: 'recover',
    withSession: frozen(async (_context, callback) => {
      events.push('locked');
      return callback(session);
    }),
    readJournalState: frozen(async () => {
      if (refuseReadAfterHandover && events.includes('commit-handover')) throw refused(0);
      return { document: Buffer.from(state.document), retained: Buffer.from(state.retained) };
    }),
    fence: frozen(async ({ step }) => {
      events.push('fence');
      return rowFor(step, continuation).fenceHeadSha256;
    }),
    effects: failAction === null ? updateEffects(events, continuation)
      : failingEffect(updateEffects(events, continuation), failAction, 3),
    recovery: Object.freeze({
      readBoundary: frozen(async ({ session: active }) => {
        events.push(active === null ? 'read-only-boundary' : 'locked-boundary');
        return boundary.input.fixedPrefix;
      }),
      readHandoverBoundary: frozen(async ({ expectedRetirementFenceSha256 }) => {
        events.push(expectedRetirementFenceSha256 === undefined ? 'handover-before-locks' : 'handover-under-locks');
        return handover({ expectedRetirementFenceSha256 });
      }),
      authenticateDelegation: frozen(async () => {
        events.push('authenticate-recovery');
        return Object.freeze({ stopPoint: 'none', delegationSha256: 'd'.repeat(64),
          transactionId: boundary.request.expected.transactionId, acceptServiceDisruption: true });
      }),
      commitHandover: frozen(async ({ expectedHeadSha256, authorization, predecessorRetirement }) => {
        events.push('commit-handover');
        return Object.freeze({ scope: 'recovery-handover-committed', point, expectedHeadSha256,
          previousHeadSha256: hash({ sampledAfter: expectedHeadSha256 }),
          headSha256: hash({ previousHeadSha256: expectedHeadSha256, delegationSha256: authorization.delegationSha256 }),
          recoveryDelegationSha256: authorization.delegationSha256,
          retirementFenceSha256: predecessorRetirement.retirementFenceSha256,
          durable: !failCommit, writes: 1, ambiguous: failCommit });
      }),
      revalidatePublications: frozen(async ({ expected }) => {
        events.push('revalidate-publications');
        return Object.freeze({ scope: 'r1-publications-revalidated', ...expected,
          originalVerified: true, candidateVerified: true });
      }),
    }),
  });
  return { host, session, state, events, request: boundary.request };
}

/** The fixed recovery sequence of the CLI adapter. */
async function recover({ host, request }) {
  const authority = Object.freeze({ oneShot: true });
  const checkpoint = await host.precheckRecovery(request, authority);
  const authorization = await host.authenticateRecoveryDelegation({ request, authority, checkpoint });
  const predecessorRetirement = await host.confirmPredecessorRetirement({ request, authority, checkpoint, authorization });
  const context = { request, authority, checkpoint, authorization, predecessorRetirement };
  return host.withRecoverySession(context, async (session) => {
    const revalidation = await host.revalidateRecoveryCheckpoint({ ...context, session });
    return host.resumeRecovery({ ...context, revalidation, session });
  });
}

test('the execution host rejects a missing action effect instead of treating it as a no-op success', () => {
  const effects = { ...updateEffects() };
  delete effects['prove-quiescence'];
  assert.throws(() => createLinuxSuccessorExecutionHost({
    operation: 'update',
    withSession: frozen(async () => {}),
    readJournalState: frozen(async () => initialJournal()),
    delegation: frozen(async () => Object.freeze({ authorityFingerprint: 'a'.repeat(64), stopPoint: 'none' })),
    preparePlan: frozen(async () => updatePlan()),
    checkpoint: frozen(async () => null),
    fence: frozen(async () => 'b'.repeat(64)),
    effects: Object.freeze(effects),
  }), /effect/);
});

test('the controller verifies the complete prefix and refuses a substituted earlier entry before taking a fence', async () => {
  const setup = ordinaryHost({ sessionOptions: { tamperFirst: true } });
  await assert.rejects(setup.host.update(Object.freeze({}), Object.freeze({})), (error) => error.code === 'SERVICE_PENDING');
  assert.equal(setup.events.includes('fence'), false);
  assert.equal(setup.events.includes('entry'), false);
});

test('normal execution cannot continue an already-open transaction without the recovery gates', async () => {
  const setup = ordinaryHost({ start: { document: evidence.documents.r1[0], retained: evidence.documents.r1[1] } });
  await assert.rejects(setup.host.update(Object.freeze({}), Object.freeze({})), (error) =>
    error.code === 'SERVICE_PENDING' && error.ambiguous === false);
  assert.equal(setup.events.some((event) => event.startsWith('effect:')), false);
  assert.equal(setup.events.includes('fence'), false);
  assert.equal(setup.events.includes('entry'), false);
});

test('every journal append follows fence, entry, head CAS, and durable reread ordering', async () => {
  const setup = ordinaryHost();
  const result = await setup.host.update(Object.freeze({}), Object.freeze({}));
  const completed = allEntries.find((entry) => entry.operation === 'update' && entry.action === 'committed' &&
    entry.substep === 'observed');
  assert.equal(result.operation, 'update');
  assert.equal(result.transactionId, completed.transactionId);
  assert.equal(result.transactionFingerprint, completed.transactionFingerprint);
  assert.equal(result.serviceGeneration, completed.serviceGeneration);
  assert.equal(setup.events.filter((event) => event === 'fence').length, setup.state.appends);
  assert.equal(setup.events.filter((event) => event === 'entry').length, setup.state.appends);
  assert.equal(setup.events.filter((event) => event === 'head').length, setup.state.appends);
  assert.deepEqual(setup.events.slice(-5), ['read', 'fence', 'entry', 'head', 'read']);
});

for (const [point, action] of [['R1', 'publish-release'], ['R2', 'stop-old']]) {
  test(`a ${point} delegation stops only after its observed entry is durable`, async () => {
    const setup = ordinaryHost({ stopPoint: point });
    await assert.rejects(setup.host.update(Object.freeze({}), Object.freeze({})), (error) =>
      error.code === 'SERVICE_PENDING' && error.ambiguous === false);
    const observed = allEntries.find((entry) => entry.operation === 'update' && entry.action === action &&
      entry.substep === 'observed');
    const persisted = parseCanonicalJsonBytes(setup.state.document, LIMITS).entries.at(-1);
    assert.equal(persisted.transactionFingerprint, observed.transactionFingerprint);
    assert.equal(setup.events.slice(-6).join(','), 'read,fence,entry,head,read,checkpoint');
    assert.equal(setup.events.filter((event) => event === 'checkpoint').length, 1);
    assert.equal(setup.events.includes(`effect:${action}`), true);
    assert.equal(setup.events.includes('effect:commit-floor'), point === 'R2');
  });
}

test('a stop without the observer\'s exact checkpoint receipt is ambiguous, not a planned hand-over', async () => {
  for (const checkpoint of [
    () => { throw new Error('response unavailable'); },
    (context) => ({ ...sealed(context), durable: false }),
    (context) => ({ ...sealed(context), point: 'R2' }),
    (context) => ({ ...sealed(context), headFingerprint: 'd'.repeat(64) }),
  ]) {
    const setup = ordinaryHost({ stopPoint: 'R1', checkpoint });
    await assert.rejects(setup.host.update(Object.freeze({}), Object.freeze({})), (error) =>
      error.code === 'SERVICE_PENDING' && error.ambiguous === true && error.writes > 0);
    assert.equal(setup.events.filter((event) => event === 'checkpoint').length, 1);
    assert.equal(setup.events.includes('effect:commit-floor'), false);
  }
});

test('a failed durable reread cannot be reported as a successful or planned hand-over', async () => {
  const setup = ordinaryHost({ stopPoint: 'R1', sessionOptions: { mismatchReread: true } });
  await assert.rejects(setup.host.update(Object.freeze({}), Object.freeze({})), (error) =>
    error.code === 'SERVICE_PENDING' && error.ambiguous === true);
  assert.equal(setup.events.includes('effect:commit-floor'), false);
});

for (const point of ['R1', 'R2']) {
  test(`recovery ${point} reruns read-only and locked predecessor checks before continuing the update`, async () => {
    const events = [];
    const setup = recoveryHost(point, events);
    const outcome = await recover(setup);

    assert.equal(outcome.assurance, 'sampled');
    assert.equal(outcome.continuation, 'complete');
    assert.equal(outcome.result.operation, 'recover');
    assert.equal(outcome.result.transactionId, setup.request.expected.transactionId);
    assert.ok(events.indexOf('read-only-boundary') < events.indexOf('authenticate-recovery'));
    assert.ok(events.indexOf('authenticate-recovery') < events.indexOf('handover-before-locks'));
    assert.ok(events.indexOf('handover-before-locks') < events.indexOf('locked'));
    assert.ok(events.indexOf('locked') < events.indexOf('locked-boundary'));
    assert.ok(events.indexOf('locked-boundary') < events.indexOf('handover-under-locks'));
    assert.ok(events.indexOf('handover-under-locks') < events.indexOf('commit-handover'));
    if (point === 'R1') assert.ok(events.indexOf('commit-handover') < events.indexOf('revalidate-publications'));
    else assert.equal(events.includes('revalidate-publications'), false);
    const firstEffect = events.findIndex((event) => event.startsWith('effect:'));
    assert.ok(events.indexOf('commit-handover') < firstEffect);
    assert.equal(events.filter(event => event === 'effect:prove-quiescence').length, 1);
    assert.equal(events.includes('effect:stop-old'), point === 'R1');
    assert.equal(events[firstEffect], point === 'R1' ? 'effect:commit-floor' : 'effect:prove-quiescence');
    assert.equal(events.includes('effect:commit-floor'), point === 'R1');
  });
}

test('ambiguous handover CAS refuses before R1 revalidation or journal continuation', async () => {
  const events = [];
  const setup = recoveryHost('R1', events, { failCommit: true });
  await assert.rejects(recover(setup), (error) =>
    error.code === 'SERVICE_PENDING' && error.ambiguous === true && error.writes === 1);
  assert.equal(events.includes('commit-handover'), true);
  assert.equal(events.includes('revalidate-publications'), false);
  assert.equal(events.some((event) => event.startsWith('effect:')), false);
  assert.equal(setup.state.appends, 0);
});

for (const point of ['R1', 'R2']) {
  test(`a journal read refused right after the ${point} hand-over still reports the hand-over record`, async () => {
    const setup = recoveryHost(point, [], { refuseReadAfterHandover: true });
    await assert.rejects(recover(setup), (error) => {
      assert.deepEqual(outcomeOf(error), { code: 'SERVICE_TEST_REFUSED', writes: 1, ambiguous: false });
      return true;
    });
    assert.equal(setup.events.includes('commit-handover'), true);
    assert.equal(setup.state.appends, 0);
  });
}

// Each append in these fixtures counts two writes and a successful effect none.
test('the writes of a failed step are added once to the writes before it', async () => {
  const update = ordinaryHost({ effects: failingEffect(updateEffects(), 'commit-floor', 3) });
  await assert.rejects(update.host.update(Object.freeze({}), Object.freeze({})), (error) => {
    assert.ok(update.state.appends > 0);
    assert.deepEqual(outcomeOf(error), { code: 'SERVICE_TEST_REFUSED', writes: 2 * update.state.appends + 3, ambiguous: false });
    return true;
  });
  const recovery = recoveryHost('R1', [], { failAction: 'verify-publications' });
  await assert.rejects(recover(recovery), (error) => {
    assert.ok(recovery.state.appends > 0);
    assert.deepEqual(outcomeOf(error), { code: 'SERVICE_TEST_REFUSED', writes: 1 + 2 * recovery.state.appends + 3, ambiguous: false });
    return true;
  });
});

test('the writes of a failed journal append are added once to the writes before it', async () => {
  const setup = ordinaryHost({ sessionOptions: { refuseAppendAfter: 4 } });
  await assert.rejects(setup.host.update(Object.freeze({}), Object.freeze({})), (error) => {
    assert.deepEqual(outcomeOf(error), { code: 'SERVICE_TEST_REFUSED', writes: 2 * 4 + 1, ambiguous: false });
    return true;
  });
  assert.equal(setup.state.appends, 4);
});
