// Offline fixture only. No unit files, manager calls, process or startup authority.
import { createHash } from 'node:crypto';
import { canonicalJsonHash as hash } from '@gjc-remote/shared/strict-json';
import {
  LINUX_PACKAGE_PROFILE, SERVICE_LIFECYCLE_LIMITS, buildServicePlatformState,
  buildServiceStartupProof, buildServiceTransaction, validateServiceStatusReceipt,
} from '@gjc-remote/shared/service-lifecycle-envelope';
import { createLinuxPackageAcquisitionInternal } from '../src/service-acquisition.js';
import { createServiceLifecycle } from '../src/service-lifecycle.js';
import { linuxServiceResourceFingerprint, loadLinuxServiceTemplates, renderLinuxDaemonDropin } from '../src/service-linux.js';
import { renderFirstInstallNetworkTemplate } from '../src/service-linux-first-install-scope.js';
import { replayStatus } from './v3-replay-status.mjs';

const models = new WeakMap();
const template = renderFirstInstallNetworkTemplate(loadLinuxServiceTemplates().daemonTemplate);
const digest = (bytes) => createHash('sha256').update(bytes).digest('hex');
const templateSha256 = digest(template);
const platform = 'linux';
const architecture = 'x64';
const component = 'daemon';
const boundary = 1_000_000; // Synthetic clock, never host event time.

function check(ok, operation = 'replay_manager') {
  if (!ok) throw Object.assign(new Error(operation), { code: 'SERVICE_STALE', operation, writes: 0 });
}

// Only the store's two shared-template observations need modeled native handles.
// The actual binding, reference CAS and cleanup accounting belong to the store.
export function managerNative(native) {
  const model = { phase: 'absent', reads: 0, scope: null, template: null, dropin: null, enabled: false };
  const descriptors = Object.getOwnPropertyDescriptors(native);
  const close = descriptors.close_service_handle.value;
  const overrides = {
    open_linux_service_scope(...args) {
      check(args.length === 2 && args[0] === null && args[1] === 'read-existing' &&
        model.scope === null && model.phase === ['suppressed', 'final'][model.reads], 'replay_template_open');
      model.scope = Object.freeze({});
      return { handle: model.scope, writes: 0 };
    },
    read_linux_service_object(...args) {
      check(args.length === 2 && model.scope !== null && args[0] === model.scope &&
        args[1] === 'daemon-template' && model.phase === ['suppressed', 'final'][model.reads], 'replay_template_read');
      model.reads++;
      return { writes: 0, snapshot: {
        objectKind: 'daemon-template', state: 'file', bytes: Buffer.from(model.template),
        facts: { owner: 'uid:0', mode: 0o100644, size: template.length, sha256: templateSha256 },
      } };
    },
    close_service_handle(...args) {
      if (model.scope !== null && args[0] === model.scope) {
        check(args.length === 1, 'replay_template_close');
        model.scope = null;
        return;
      }
      return close(...args);
    },
  };
  const wrapped = Object.freeze(Object.create(Object.getPrototypeOf(native), {
    ...descriptors, ...Object.getOwnPropertyDescriptors(overrides),
  }));
  models.set(wrapped, model);
  return wrapped;
}

function resource(serviceKey, configuration, release, restart, enablementLink) {
  const dropin = renderLinuxDaemonDropin({ configuration, restart, entrypointPath: release.entrypointPath,
    releaseFingerprint: release.applicationManifestFingerprint });
  const resourceDescriptor = Object.freeze({ kind: 'linux-service-resource/v1', component, serviceKey,
    botUnitSha256: null, templateSha256, dropinSha256: digest(dropin), enablementLink });
  return Object.freeze({ resourceDescriptor, resourceFingerprint: linuxServiceResourceFingerprint(resourceDescriptor) });
}

export function modeledManager({ native, store, request, binding, candidate, compatibility, hostState, observer }) {
  const model = models.get(native);
  check(model?.phase === 'absent' && request.target.component === component && request.roles.system.value === 'uid:0');
  const { serviceKey } = binding;
  const applicationManifestFingerprint = candidate.manifest.manifestFingerprint;
  const inputs = hash({ request, hostState }); // Host state (including writes) is fixture-prepared.
  const checkpoint = () => check(inputs === hash({ request, hostState }), 'replay_inputs');
  let session, plan, installed, trial, startupProof, activation, settlementFingerprint, observed;
  let used = false;
  const expect = (phase) => check(model.phase === phase, 'replay_phase');
  function append(phase, substep) {
    const journal = session.readJournal();
    const previous = journal.entries.at(-1);
    check(journal.pending === null && previous.transactionFingerprint === journal.head.value.transactionFingerprint &&
      previous.schemaVersion === 3 && previous.serviceKey === serviceKey &&
      previous.candidate.applicationManifestFingerprint === applicationManifestFingerprint, 'replay_journal');
    const next = buildServiceTransaction({ ...previous, phase, substep,
      previousJournalFingerprint: previous.transactionFingerprint });
    session.appendJournal(next);
    return next;
  }
  function action(phase, mutate, existingIntent = false) {
    if (!existingIntent) append(phase, 'intent');
    append(phase, 'action');
    mutate();
    return append(phase, 'observed');
  }
  function setDropin(release, restart) {
    model.entrypointPath = release.entrypointPath;
    model.dropin = renderLinuxDaemonDropin({ configuration: request.configuration, restart,
      entrypointPath: model.entrypointPath, releaseFingerprint: release.applicationManifestFingerprint });
  }
  const serviceController = {
    writes: 0, // Modeled operations never mutate OS resources. Store writes are counted separately.
    probe() {
      if (['absent', 'published'].includes(model.phase)) return { platformPhase: 'absent' };
      if (model.phase === 'final') return { platformPhase: 'final', ...plan.final };
      return { platformPhase: 'trial', ...plan.trial };
    },
    probeInitialInstall() {
      expect('absent');
      check(session.readJournal().entries.length === 0 && !session.readReferences().present);
      return { platformPhase: 'absent' };
    },
    publishSuppressedResource({ release, expectedCurrentSha256 }) {
      expect('published');
      check(expectedCurrentSha256 === null && release.applicationManifestFingerprint === applicationManifestFingerprint &&
        resource(serviceKey, request.configuration, release, 'no', 'absent').resourceFingerprint === plan.trial.resourceFingerprint);
      // Lifecycle wrote the first intent. No sibling template or instance directory exists.
      const phase = 'transition-marker-intent';
      action(phase, () => { model.template = Buffer.from(template); }, true);
      action(phase, () => { model.phase = 'dropin-directory'; });
      action(phase, () => { expect('dropin-directory'); setDropin(release, 'no'); });
      action(phase, () => { model.phase = 'suppressed'; }); // reload
      return plan.trial;
    },
    startTrial({ expectedResourceFingerprint }) {
      expect('armed');
      check(expectedResourceFingerprint === plan.trial.resourceFingerprint);
      append('trial-start-intent', 'intent');
      append('trial-start-intent', 'action');
      model.phase = 'running';
      const tx = append('trial-start-observed', 'observed');
      const boot = hash({ kind: 'modeled-boot', serviceKey });
      trial = Object.freeze({ resourceFingerprint: expectedResourceFingerprint, transactionFingerprint: tx.transactionFingerprint,
        bootId: `linux:${boot.slice(0, 8)}-${boot.slice(8, 12)}-${boot.slice(12, 16)}-${boot.slice(16, 20)}-${boot.slice(20, 32)}`,
        invocation: hash({ kind: 'modeled-invocation', transaction: tx.transactionFingerprint }).slice(0, 32),
        pid: '27131', uid: request.roles.daemon.value.slice(4), boundary });
      return trial;
    },
    async runStartupGate({ trial: current, observeApplication }) {
      expect('running');
      check(current === trial);
      const tx = append('starting', 'intent');
      const applicationEvidenceFingerprint = await observeApplication(current);
      const proof = buildServiceStartupProof({ component, serviceKey, platform, architecture,
        serviceGeneration: tx.serviceGeneration, transactionId: tx.transactionId, resourceProof: tx.final.resourceProof,
        applicationManifestFingerprint, bootFingerprint: hash({ kind: 'linux-boot/v1', bootId: trial.bootId }),
        processEpochFingerprint: hash({ kind: 'modeled-process', trial }),
        platformEvidenceFingerprint: hash({ kind: 'modeled-platform', serviceKey, trial }),
        applicationEvidenceFingerprint, platformState: buildServicePlatformState(platform, 'trial'),
        startBoundaryMs: boundary, observedAtMs: boundary + 1, expiresAtMs: boundary + SERVICE_LIFECYCLE_LIMITS.startupWindowMs,
        startupEvidence: 'fresh-current-epoch', connectivityObservation: 'startup-only' });
      startupProof = session.publishStartupProof(proof, session.readStartupProof()).value.startupProof;
      append('startup-observed', 'observed');
      model.phase = 'trial';
      return { startupProof: proof };
    },
    armFinalRestart({ release }) {
      expect('trial-checked');
      check(resource(serviceKey, request.configuration, release, 'on-failure', 'owned').resourceFingerprint === plan.final.resourceFingerprint);
      action('activation-observed', () => setDropin(release, 'on-failure'));
      action('activation-observed', () => { model.phase = 'final-restart-armed'; }); // reload
    },
    enableFinal() {
      expect('final-restart-armed-checked');
      // The shared enablement directory exists; only the instance link is new.
      action('activation-observed', () => { model.enabled = true; });
      activation = action('activation-observed', () => { model.phase = 'final'; }); // reload
      return plan.final;
    },
  };

  async function install() {
    check(!used);
    used = true;
    const life = createServiceLifecycle({ native, store, platform, architecture,
      acquisition: ({ session }) => createLinuxPackageAcquisitionInternal({ session, native, source: binding.source }, candidate),
      planResource({ session: opened, release }) {
        check(opened.serviceKey === serviceKey && release.applicationManifestFingerprint === applicationManifestFingerprint);
        session = opened;
        plan = Object.freeze({ trial: resource(serviceKey, request.configuration, release, 'no', 'absent'),
          final: resource(serviceKey, request.configuration, release, 'on-failure', 'owned') });
        return plan;
      },
      createServiceController({ session: opened }) { check(session === opened); return serviceController; },
      compatibility({ session: opened, release }) {
        checkpoint();
        check(observer.prepareHost(), 'replay_prepare_host');
        check(session === opened && release.applicationManifestFingerprint === applicationManifestFingerprint &&
          hostState.ambiguous === false && Number.isSafeInteger(hostState.writes) && hostState.writes > 0);
        // The real install store calls verifyCandidate with this prepared state during extraction.
      },
      firstInstallChecks: {
        evidenceProfile: LINUX_PACKAGE_PROFILE, checkpoint,
        async afterPublication(info) {
          expect('absent');
          await compatibility.verifyPublished({ candidate, binding, ...info });
          settlementFingerprint = info.publication.binding.settlementFingerprint;
          model.phase = 'published';
        },
        async armWitness(info) {
          expect('suppressed');
          const slot = session.readReferences().value.provisional;
          check(info.session === session && info.planned === plan && slot.transactionNonce === info.tx.transactionNonce &&
            slot.artifacts[0].settlementFingerprint === settlementFingerprint && slot.artifacts[1].artifactFingerprint === templateSha256 &&
            await compatibility.revalidate() === true);
          model.phase = 'armed';
        },
        async revalidateWitness(current, phase) {
          expect(phase);
          check(current === trial && session.readStartupProof().value.startupProof === startupProof &&
            await compatibility.revalidate() === true);
          model.phase = `${phase}-checked`;
        },
        revalidateCompatibility() { expect('final'); return compatibility.revalidate(); },
      },
      observeApplication(current) {
        expect('running');
        check(current === trial);
        return hash({ kind: 'modeled-startup', trial, applicationManifestFingerprint });
      },
    });
    installed = await life.install(request);
    return installed;
  }

  // Pin the read-only session to this installation, not merely to a matching package.
  function projection(reader, release) {
    const journal = reader.readJournal();
    const tx = journal.entries.at(-1);
    const manifest = reader.readManifest('current').value;
    const resource = reader.readResourceProof('current').value;
    const refs = reader.readReferences().value;
    const { floor, pending } = reader.readApplicationFloor();
    const [app, shared] = refs.current.artifacts;
    check(journal.pending === null && journal.head.value.transactionFingerprint === tx.transactionFingerprint &&
      journal.entries[0].transactionFingerprint === installed.transactionFingerprint && tx.transactionId === installed.transactionId &&
      tx.schemaVersion === 3 && tx.evidenceProfile === LINUX_PACKAGE_PROFILE && tx.serviceKey === serviceKey &&
      tx.phase === 'committed' && tx.substep === 'observed' && tx.previousJournalFingerprint === activation.transactionFingerprint &&
      tx.final.manifestFingerprint === manifest.manifestFingerprint && tx.final.resourceProof === resource.resourceProof &&
      manifest.resourceProof === resource.resourceProof && resource.platformResourceFingerprint === plan.final.resourceFingerprint &&
      release.applicationManifestFingerprint === applicationManifestFingerprint && manifest.applicationManifestFingerprint === applicationManifestFingerprint &&
      manifest.serviceGeneration === installed.serviceGeneration && installed.serviceGeneration === 1 &&
      !pending && !floor.activeReservation && floor.committedSequence === candidate.manifest.releaseSequence &&
      floor.committedTransactionId === tx.transactionId && floor.committedTransactionNonce === tx.transactionNonce &&
      floor.committedManifestFingerprint === applicationManifestFingerprint && floor.committedPublicationFingerprint === app.bindingFingerprint &&
      refs.provisional === null && refs.previous === null && refs.current.transactionNonce === tx.transactionNonce &&
      app.manifestFingerprint === applicationManifestFingerprint && app.settlementFingerprint === settlementFingerprint &&
      shared.artifactFingerprint === templateSha256 && reader.readStartupProof().value.startupProof === startupProof,
    'replay_projection');
    return Object.freeze({ serviceKey, serviceGeneration: manifest.serviceGeneration, transactionFingerprint: tx.transactionFingerprint,
      manifestFingerprint: manifest.manifestFingerprint, resourceProof: resource.resourceProof, applicationManifestFingerprint,
      committedSequence: floor.committedSequence, settlementFingerprint, templateSha256,
      platformResourceFingerprint: resource.platformResourceFingerprint });
  }

  async function status(readStore, fault) {
    expect('final');
    check(installed && model.enabled && model.scope === null && model.reads === 2 && [undefined, 'bracket', 'projection'].includes(fault));
    checkpoint();
    const bracket = replayStatus({ serviceKey, roles: request.roles, configuration: request.configuration,
      template: model.template, dropin: model.dropin, entrypointPath: model.entrypointPath, trial, fault });
    let facts;
    const life = createServiceLifecycle({ platform, architecture, store: readStore, clock: () => boundary + 2,
      createServiceController({ session: reader, release, locks }) {
        facts = projection(reader, release);
        return bracket.serviceController(reader, locks, facts);
      },
    });
    const result = await life.status({ schemaVersion: 1, target: request.target, roles: request.roles });
    const { writes, ...receipt } = result;
    validateServiceStatusReceipt(receipt);
    check(writes === 0 && receipt.serviceKey === serviceKey && receipt.component === component &&
      receipt.platform === platform && receipt.architecture === architecture && receipt.serviceGeneration === facts.serviceGeneration &&
      receipt.manifestFingerprint === facts.manifestFingerprint && receipt.resourceProof === facts.resourceProof &&
      receipt.ownership === 'owned' && receipt.service === 'running' && receipt.activation === 'enabled' && receipt.recovery === 'clean' &&
      receipt.tree === 'unknown' && receipt.startupEvidence === 'historical-current-epoch' && receipt.connectivityObservation === 'unknown' &&
      receipt.observedAtMs === boundary + 2, 'replay_receipt');
    bracket.seal();
    observed = facts;
    return result;
  }
  return Object.freeze({ install, status, evidence() { check(observed !== undefined); return observed; } });
}
