// Joins the locked session, the step effects, the registry witness and the
// observer link into the dependencies of one execution host. It decides nothing
// about journal order or authority: the host, the journal checker and the
// observer do. Everything outside this process arrives through `deps`.
import { createHash } from 'node:crypto';
import { canonicalJsonBytes, canonicalJsonHash, parseCanonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import {
  buildServicePlatformState, buildServiceStartupProof, SERVICE_LIFECYCLE_LIMITS,
} from '@gjc-remote/shared/service-lifecycle-envelope';
import { inspectLinuxSuccessorJournal } from '../../scripts/linux-successor-journal.mjs';
import { linuxSuccessorEvidenceDigest } from '../../scripts/linux-successor-evidence.mjs';
import { linuxServiceResourceFingerprint, renderLinuxDaemonDropin } from './service-linux.js';
import { FIRST_INSTALL_ARCHIVE, FIRST_INSTALL_MANIFEST } from './service-linux-install-candidate.js';
import {
  linuxSuccessorCommandArgv, LINUX_SUCCESSOR_SERVICE_KEY, LINUX_SUCCESSOR_UNIT,
} from './service-linux-successor-command.js';
import { LINUX_SUCCESSOR_OPERATION_ACTIONS } from './service-linux-successor-host.js';
import { createLinuxSuccessorRecordEffects, publishLinuxSuccessorStartup } from './service-linux-successor-record-effects.js';
import { createLinuxSuccessorReleaseEffects } from './service-linux-successor-release-effects.js';
import { createLinuxSuccessorController } from './service-linux-successor-systemd.js';
import { createLinuxSuccessorSystemdEffects } from './service-linux-successor-systemd-effects.js';
import { createLinuxSuccessorWitness } from './service-linux-successor-witness.js';

const LIMITS = Object.freeze({ maxBytes: 16 << 20, maxDepth: 48, maxNodes: 500_000 });
const CGROUP = `/sys/fs/cgroup/system.slice/${LINUX_SUCCESSOR_UNIT}`;
// The registry fails an epoch without a PONG 60 seconds after its arm.
const OBSERVE_MS = 55_000;
const EXEC_MS = 5_000;
const RETRY_MS = 500;

const parse = (bytes) => parseCanonicalJsonBytes(bytes, LIMITS);
const observed = (document, action) =>
  document.entries.find((entry) => entry.action === action && entry.substep === 'observed')?.evidence ?? null;

function check(condition) {
  if (!condition) {
    throw Object.assign(new Error('Linux successor composition refused'), {
      code: 'SERVICE_PENDING', writes: 0, ambiguous: false,
    });
  }
}

function releaseAt(archiveSha256, applicationManifestFingerprint) {
  return { entrypointPath: `/opt/gjc-remote/releases/${archiveSha256}/daemon/src/daemon.js`, applicationManifestFingerprint };
}

// Only two releases exist here: the installed one and the one this journal published.
function releaseFor(document, manifestFingerprint) {
  if (manifestFingerprint === FIRST_INSTALL_MANIFEST) return releaseAt(FIRST_INSTALL_ARCHIVE, manifestFingerprint);
  const published = observed(document, 'publish-release');
  check(published !== null && published.manifestFingerprint === manifestFingerprint);
  return releaseAt(published.artifactFingerprint, manifestFingerprint);
}

function resourceFor({ configuration, templateSha256 }, release, restart, enablementLink) {
  const dropin = renderLinuxDaemonDropin({ configuration, restart, entrypointPath: release.entrypointPath,
    releaseFingerprint: release.applicationManifestFingerprint });
  return linuxServiceResourceFingerprint({ kind: 'linux-service-resource/v1', component: 'daemon',
    serviceKey: LINUX_SUCCESSOR_SERVICE_KEY, botUnitSha256: null, templateSha256,
    dropinSha256: createHash('sha256').update(dropin).digest('hex'), enablementLink });
}

function memberFingerprint(processes) {
  return canonicalJsonHash({ kind: 'linux-cgroup-members/v3',
    members: processes.map(({ state, ...identity }) => identity).sort((left, right) => left.pid - right.pid) });
}

/** Rebuild the published journal from CONTROL, for the next transaction's controller. */
function publishedJournal(session, anchor) {
  const { head, entries, pending } = session.readJournal();
  check(pending === null);
  const published = parse(head.bytes);
  const document = canonicalJsonBytes({ anchor, head: published,
    entries: entries.slice(anchor.snapshot.journalEntries.length).map(({ bytes }) => parse(bytes)) }, LIMITS);
  const retained = canonicalJsonBytes({ anchorFingerprint: canonicalJsonHash(anchor, LIMITS),
    headFingerprint: published.headFingerprint, pendingFingerprint: null }, LIMITS);
  inspectLinuxSuccessorJournal(document, retained);
  return { document, retained };
}

/**
 * `deps`: operation, transaction and transactions (the fixed plan), machineId,
 * bootId, g1 { sha256, sampler }, self (this controller's process identity),
 * sessionInput and openSession, openLink(readJournal), invoke, transitionClient,
 * peerIdentity, captureProcess(query), inspectSource(generation),
 * inspectAuthority(request, authority), readCursor(), nowMs(), wait(ms), and
 * state { readJournal, saveJournal, readCheckpoint, saveCheckpoint, readDelegation }.
 */
export function composeLinuxSuccessorHostOptions(deps) {
  const { operation, transaction, state } = deps;
  const daemonUid = deps.sessionInput.roles.daemon;
  const recovering = operation === 'recover';
  let active = null;
  let link = null;
  let chain = null;

  const observerLink = () => (link ??= deps.openLink(() => active.session.readJournal()));
  const readStored = () => (recovering ? state.readCheckpoint() : state.readJournal());

  function bind(session) {
    const { anchor } = parse(readStored().document);
    const { installation } = anchor;
    const channel = observerLink();
    const controller = createLinuxSuccessorController({ session, invoke: deps.invoke,
      configuration: installation.configuration, serviceKey: LINUX_SUCCESSOR_SERVICE_KEY });
    let boundary = null;

    // A second kernel read of the same cgroup. The successor addon has no process
    // tree walk, so `tree` repeats this read and is no independent evidence.
    async function captureTreeEvidence() {
      const cgroup = await session.withLease(() => session.systemd.readCgroup(CGROUP));
      check(cgroup !== null);
      const { processes, treeFingerprint, processCount } = cgroup;
      return { cgroup, tree: { processes, treeFingerprint, processCount } };
    }

    const stopped = recovering && state.readCheckpoint().point === 'R2'
      ? chain.records.find((record) => record.kind === 'registry-stop') : null;
    const witness = createLinuxSuccessorWitness({ transitionClient: deps.transitionClient,
      observerLink: channel.observerLink, observer: channel.observer, transactions: deps.transactions,
      binding: { unitName: LINUX_SUCCESSOR_UNIT, daemonUid, peerIdentity: deps.peerIdentity },
      captureTreeEvidence, captureSocketEvidence: deps.captureProcess,
      ...(stopped === null ? { trial: transaction.serviceGeneration - 1 }
        : { resume: { currentTrial: 1, stop: { request: stopped.request, response: stopped.response } } }) });

    async function observe(trial) {
      const deadline = deps.nowMs() + OBSERVE_MS;
      for (;;) {
        const result = await witness.observe(trial);
        if (result !== null || deps.nowMs() >= deadline) return result;
        await deps.wait(RETRY_MS);
      }
    }

    const captureDaemon = (mainPid) => deps.captureProcess({ pid: Number(mainPid), expectedUid: daemonUid, socket: null });

    async function resolveTrial(context, current, observation) {
      const stopping = context.step.action === 'stop-old';
      const { cgroup, manager } = observation;
      const daemon = await captureDaemon(manager.MainPID);
      const started = stopping
        ? { boundaryMs: parse(session.readRecord('startup').bytes).startBoundaryMs, preStartCursor: null } : boundary;
      check(started !== null);
      return { unitName: LINUX_SUCCESSOR_UNIT, bootId: deps.bootId, ...started, invocationId: manager.InvocationID,
        mainPid: daemon.pid, mainStartTime: daemon.startTime, executable: daemon.executable, owner: `uid:${daemon.uid}`,
        cgroupPath: CGROUP, cgroupIdentity: cgroup.identity, treeFingerprint: cgroup.treeFingerprint,
        cgroupTreeFingerprint: cgroup.treeFingerprint, cgroupMemberFingerprint: memberFingerprint(cgroup.processes),
        transactionFingerprint: current.transactionFingerprint, resourceFingerprint: observation.resourceFingerprint,
        releaseFingerprint: (stopping ? current.plan.old : current.plan.candidate).applicationManifestFingerprint,
        daemonImage: daemon.image };
    }

    async function captureStartBoundary() {
      const preStartCursor = deps.readCursor();
      boundary = { boundaryMs: deps.nowMs(), preStartCursor };
      return { startBoundaryMs: boundary.boundaryMs };
    }

    // systemctl returns for Type=simple before the new process has executed the
    // runtime. The collector refuses until then, so ask again for a short time.
    // The cgroup is not read here: a read during exec makes the session unusable.
    async function resolveStartEvidence() {
      const deadline = deps.nowMs() + EXEC_MS;
      for (;;) {
        try {
          const { stdout } = await deps.invoke(linuxSuccessorCommandArgv().show);
          const daemon = await captureDaemon(/^MainPID=([1-9][0-9]*)$/m.exec(stdout)?.[1]);
          return { startBoundaryMs: boundary.boundaryMs, processEpochFingerprint: canonicalJsonHash({
            kind: 'linux-process-epoch/v1', pid: daemon.pid, startTime: daemon.startTime,
            executable: daemon.executable, owner: `uid:${daemon.uid}` }) };
        } catch (error) {
          if (deps.nowMs() >= deadline) throw error;
          await deps.wait(RETRY_MS);
        }
      }
    }

    async function resolveStartupEvidence(_context, current, { trial, witness: seen, startEvidence }) {
      const { unitName, transactionFingerprint, invocationId, mainPid, cgroupPath, cgroupIdentity,
        cgroupTreeFingerprint, cgroupMemberFingerprint, preStartCursor } = trial;
      return buildServiceStartupProof({ component: 'daemon', serviceKey: LINUX_SUCCESSOR_SERVICE_KEY,
        platform: 'linux', architecture: 'x64', serviceGeneration: current.serviceGeneration,
        transactionId: current.transactionId, resourceProof: current.plan.final.resourceProof,
        applicationManifestFingerprint: current.plan.final.applicationManifestFingerprint,
        bootFingerprint: canonicalJsonHash({ kind: 'linux-boot/v1', bootId: `linux:${deps.bootId}` }),
        processEpochFingerprint: startEvidence.processEpochFingerprint,
        platformEvidenceFingerprint: canonicalJsonHash({ kind: 'linux-platform-evidence/v1', unitName,
          transactionFingerprint, invocationId, mainPid, cgroupPath, cgroupIdentity, cgroupTreeFingerprint,
          cgroupMemberFingerprint, preStartCursor }),
        applicationEvidenceFingerprint: seen.applicationEvidenceFingerprint,
        platformState: buildServicePlatformState('linux', 'trial'), startBoundaryMs: startEvidence.startBoundaryMs,
        observedAtMs: deps.nowMs(), expiresAtMs: startEvidence.startBoundaryMs + SERVICE_LIFECYCLE_LIMITS.startupWindowMs,
        startupEvidence: 'fresh-current-epoch', connectivityObservation: seen.connectivityObservation });
    }

    async function resolveRelease(context, current) {
      const release = context.step.action === 'suppress-old' ? current.plan.old : current.plan.candidate;
      return releaseFor(parse(context.document), release.applicationManifestFingerprint);
    }

    const activates = operation !== 'uninstall';
    const systemd = createLinuxSuccessorSystemdEffects({ operation, controller,
      witness: Object.freeze({ ...witness, observe }),
      resolveTrial: Object.freeze(resolveTrial), resolveRelease: Object.freeze(resolveRelease),
      ...(activates ? { captureStartBoundary: Object.freeze(captureStartBoundary),
        resolveStartEvidence: Object.freeze(resolveStartEvidence),
        resolveStartupEvidence: Object.freeze(resolveStartupEvidence) } : {}) });
    const release = activates
      ? createLinuxSuccessorReleaseEffects({ operation, session, native: deps.sessionInput.native }) : null;
    const effects = { ...release?.effects, ...createLinuxSuccessorRecordEffects({ operation, session }), ...systemd };
    if (activates) {
      effects['observe-startup'] = async (context) => {
        const result = await systemd['observe-startup'](context);
        if (result.ambiguous) return result;
        return { ...result, writes: result.writes + publishLinuxSuccessorStartup(session, result.evidence) };
      };
    }
    return { session, anchor, witness, effects, release };
  }

  async function withSession(_context, callback) {
    check(active === null);
    const session = deps.openSession(deps.sessionInput);
    let failure = null;
    let result;
    let committed = false;
    try {
      active = bind(session);
      result = await callback(session);
      committed = true;
      state.saveJournal(publishedJournal(session, active.anchor));
    } catch (error) { failure = { error }; }
    active?.witness.close();
    active = null;
    try { session.close(); } catch (error) {
      // A lock may still be held, so not even a planned stop is a clean one.
      failure = { error: failure === null ? error : Object.assign(new Error('Linux successor session was not closed'), {
        code: failure.error?.code, writes: failure.error?.writes, ambiguous: true,
      }) };
    }
    if (failure !== null) {
      // The transaction ended, but its journal was not kept or a lock not released.
      if (committed) {
        throw Object.assign(new Error('Linux successor transaction was not closed'), {
          code: 'SERVICE_PENDING', writes: result.writes, ambiguous: true,
        });
      }
      throw failure.error;
    }
    await link.close();
    return result;
  }

  async function readJournalState({ request, authority }) {
    const grant = deps.inspectAuthority(request, authority);
    const { document, retained } = readStored();
    check(parse(retained).anchorFingerprint === grant.anchorFingerprint &&
      grant.transactionId === transaction.transactionId && grant.transactionNonce === transaction.transactionNonce);
    return { document, retained };
  }

  async function fence({ step, document }) {
    const { anchor, entries } = parse(document);
    const initial = anchor.snapshot.journalEntries;
    const { serviceGeneration, transactionId, transactionNonce, ordinal, action, substep } = step;
    const { headSha256 } = await observerLink().stepFence({
      nextEntryPosition: { sequence: initial.length + entries.length + 1, serviceGeneration, transactionId,
        transactionNonce, ordinal, action, substep },
      previousJournalFingerprint: (entries.at(-1) ?? initial.at(-1).value).transactionFingerprint });
    return headSha256;
  }

  async function delegation({ request, authority }) {
    const { authorityFingerprint, stopPoint } = deps.inspectAuthority(request, authority);
    return { authorityFingerprint, stopPoint };
  }

  // The administrator states the installed state that the request was made for.
  // Another state is refused here, before the first journal entry.
  function checkExpected({ roles, expected }) {
    const value = (name) => parse(active.session.readRecord(name).bytes);
    const manifest = value('manifest:current');
    const stated = { serviceGeneration: manifest.serviceGeneration, resourceProof: value('resource:current').resourceProof,
      currentManifestFingerprint: manifest.manifestFingerprint };
    if (operation === 'rollback') {
      stated.predecessorManifestFingerprint = value('references').previous?.artifacts
        .find(({ artifactKind }) => artifactKind === 'application').manifestFingerprint;
    }
    if (operation === 'update' || Object.hasOwn(expected, 'applicationSequenceFloor')) {
      stated.applicationSequenceFloor = value('floor').committedSequence;
    }
    if (canonicalJsonHash(roles) !== canonicalJsonHash(active.anchor.installation.roles) ||
        Object.keys(stated).some((name) => expected[name] !== stated[name])) {
      throw Object.assign(new Error('Linux successor request is stale'), {
        code: 'SERVICE_STALE', writes: 0, ambiguous: false,
      });
    }
  }

  async function preparePlan({ request, authority }) {
    const { authorityFingerprint, transactionId, transactionNonce } = deps.inspectAuthority(request, authority);
    checkExpected(request);
    const plan = { transactionId, transactionNonce, authorityFingerprint, candidate: null, suppressedCandidate: null,
      afterResource: null };
    if (operation !== 'update') return plan;
    const { manifest, inspection } = await deps.inspectSource(2);
    const release = releaseAt(manifest.archive.sha256, manifest.manifestFingerprint);
    const { installation } = active.anchor;
    return { ...plan, candidate: { applicationManifestFingerprint: manifest.manifestFingerprint,
      releaseTreeFingerprint: inspection.treeFingerprint, compatibilityFingerprint: canonicalJsonHash(manifest.compatibility) },
    suppressedCandidate: resourceFor(installation, release, 'no', 'absent'),
    afterResource: resourceFor(installation, release, 'on-failure', 'owned') };
  }

  // Saved before it is sealed: a sealed checkpoint without this file could not
  // be recovered, while an unsealed file gives no recovery at all.
  async function checkpoint({ point, headFingerprint }) {
    const journal = publishedJournal(active.session, active.anchor);
    check(parse(journal.document).head.headFingerprint === headFingerprint);
    state.saveCheckpoint({ point, fenceHeadSha256: parse(journal.document).entries.at(-1).fenceHeadSha256,
      predecessor: deps.self, ...journal });
    return observerLink().checkpoint({ point, headFingerprint });
  }

  function readControl() {
    if (active !== null) return active.session.readJournal();
    const session = deps.openSession(deps.sessionInput);
    try { return session.readJournal(); } finally { session.close(); }
  }

  async function readBoundary({ request }) {
    const { point, fenceHeadSha256, predecessor, document, retained } = state.readCheckpoint();
    chain = await observerLink().readChain();
    const end = chain.records.findIndex((record) => record.kind === 'checkpoint');
    check(end >= 0);
    const records = chain.records.slice(0, end + 1);
    return { machine: deps.machineId, boot: deps.bootId, sampler: deps.g1.sampler,
      checkpoint: { point, journal: { document, retained }, fenceHeadSha256, predecessor },
      verifiedG1MarkerSha256: deps.g1.sha256,
      originalDelegationBytes: state.readDelegation(parse(document).entries.at(-1).plan.authorityFingerprint),
      requestBytes: canonicalJsonBytes(request, LIMITS), control: readControl(), records,
      headSha256: linuxSuccessorEvidenceDigest(records.at(-1)) };
  }

  async function readHandoverBoundary({ request, expectedRetirementFenceSha256 }) {
    const fixedPrefix = await readBoundary({ request });
    const stop = fixedPrefix.checkpoint.point === 'R2'
      ? chain.records.find((record) => record.kind === 'registry-stop') : null;
    return { fixedPrefix, growingEvidence: { records: chain.records, headSha256: chain.headSha256,
      journal: fixedPrefix.checkpoint.journal, recoveryDelegationSha256: null },
    observerStop: stop === null ? null : { request: stop.request, response: stop.response },
    ...(expectedRetirementFenceSha256 === undefined ? {} : { expectedRetirementFenceSha256 }) };
  }

  async function authenticateDelegation({ request, authority }) {
    const { stopPoint, delegationSha256, transactionId, acceptServiceDisruption } = deps.inspectAuthority(request, authority);
    return Object.freeze({ stopPoint, delegationSha256, transactionId, acceptServiceDisruption });
  }

  async function commitHandover({ checkpoint: { point }, authorization, predecessorRetirement, expectedHeadSha256 }) {
    const { retirementFenceSha256, checkpointHeadFingerprint, checkpointFenceHeadSha256, predecessor } = predecessorRetirement;
    const { delegationSha256 } = authorization;
    const receipt = await observerLink().commitHandover({ expectedHeadSha256, point, transaction, delegationSha256,
      checkpointHeadFingerprint, checkpointFenceHeadSha256, predecessor, retirementFenceSha256 });
    return Object.freeze({ scope: 'recovery-handover-committed', point, expectedHeadSha256: receipt.expectedHeadSha256,
      previousHeadSha256: receipt.previousHeadSha256, headSha256: receipt.headSha256,
      recoveryDelegationSha256: delegationSha256, retirementFenceSha256, durable: receipt.durable, writes: 1, ambiguous: false });
  }

  async function revalidatePublications(input) {
    const verified = await active.release.revalidatePublications(input);
    const document = parse(input.journal.document);
    const readback = ({ manifestFingerprint, treeFingerprint, bindingFingerprint }) =>
      ({ manifestFingerprint, releaseTreeFingerprint: treeFingerprint, bindingFingerprint });
    await observerLink().publicationRevalidation({ reservationFingerprint: observed(document, 'reserve'),
      current: readback(document.anchor.snapshot.records.references.value.current.artifacts[0]),
      candidate: readback(observed(document, 'publish-release')) });
    return verified;
  }

  const frozen = (functions) => Object.freeze(Object.fromEntries(
    Object.entries(functions).map(([name, call]) => [name, Object.freeze(call)])));
  const effects = frozen(Object.fromEntries(LINUX_SUCCESSOR_OPERATION_ACTIONS[operation].map((action) =>
    [action, async (context) => active.effects[action](context)])));
  return Object.freeze({ operation, effects, ...frozen({ withSession, readJournalState, fence }),
    ...(recovering
      ? { recovery: frozen({ readBoundary, readHandoverBoundary, authenticateDelegation, commitHandover, revalidatePublications }) }
      : frozen({ delegation, preparePlan, ...(operation === 'update' ? { checkpoint } : {}) })) });
}
