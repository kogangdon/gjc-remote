import assert from 'node:assert/strict';
import { roles } from './service-linux-model.mjs';
import {
  botInstallRequest, botRecoverRequest, botRollbackRequest, botStatusRequest, botUninstallRequest, botUpdateRequest, createBotModel,
} from './service-linux-bot-model.mjs';
import { createPinnedDeploymentInstallation } from './pinned-deployment-installation.mjs';
import { buildSignedRelease } from './service-release-model.mjs';

// The real host, lifecycle, store and recovery code over one in-memory host. Its systemd
// states were measured on systemd 255 with a stand-in bot. This is not host evidence.
export const installation = await createPinnedDeploymentInstallation({ keyIds: ['deployment-test'], includeBotHost: true });
const { createLinuxBotHost } = installation.botHost;
export const release = buildSignedRelease(installation, { applicationSequence: 1 });
export const run = (model, operation, request) => createLinuxBotHost({ operation, ...model.authorities() })[operation](request);

export function records(model) {
  const session = installation.store.createServiceStore({ native: model.store.facade, roles, target: { component: 'bot' },
    platform: 'linux', architecture: 'x64' }).openReadOnly();
  if (session === null) return null;
  try {
    const { entries, pending } = session.readJournal();
    return { entry: entries.at(-1), pending: pending !== null, manifest: session.readManifest('current'),
      resource: session.readResourceProof('current').present, startup: session.readStartupProof().present,
      references: session.readReferences().value, tombstone: session.readTombstone().present,
      manual: session.readManualCleanup().present, floor: session.readApplicationFloor().floor.committedSequence };
  } finally { session.close(); }
}
export const recover = (model) => run(model, 'recover', botRecoverRequest(records(model).entry));

export function outcome(model) {
  const { entry, manifest, references, ...left } = records(model);
  return { ...left, head: `${entry.phase}/${entry.substep}`, manifest: manifest.present,
    references: references && [references.serviceGeneration, references.current, references.previous, references.provisional],
    unit: model.systemd.phase(), link: model.systemd.mapFor().has('enablement-link'), running: model.systemd.process !== null };
}
// The state that a controller leaves when `refuse` keeps its mutating calls from having an effect.
// `from` is the release that the operation installs.
export async function interrupt(state, operation, request, refuse, from = release) {
  const model = createBotModel(from, state);
  model.refuse = refuse;
  let ended = false;
  try { await run(model, operation, request ?? botRecoverRequest(records(model).entry)); } catch { ended = true; }
  return { ended, state: model.save() };
}
// One complete run with the state before each mutating call: what a process that ends there leaves.
export async function trace(state, operation, request, from = release) {
  const model = createBotModel(from, state);
  const states = [];
  model.refuse = () => { states.push(model.save()); return false; };
  await run(model, operation, request ?? botRecoverRequest(records(model).entry));
  return { steps: model.steps, states, state: model.save() };
}
export const refuseOnly = (index) => (_, position) => position === index;
const HOST_CALL = /^(start|stop|reset-failed|daemon-reload|(publish|remove)_linux_service_object:.*)$/;
// The controller ends before any of its calls, or it lives on after one refused change of the
// host. A state that is byte for byte the one before it is left out.
export async function leftovers(traced, state, operation, request, from = release) {
  const all = traced.states.map((left, index) => ({ name: `before ${index} ${traced.steps[index]}`, state: left }))
    .filter((_, index) => index === 0 || !traced.states[index].equals(traced.states[index - 1]));
  for (const [index, step] of traced.steps.entries()) {
    if (!HOST_CALL.test(step)) continue;
    const refused = await interrupt(state, operation, request, refuseOnly(index), from);
    assert.equal(refused.ended, true);
    all.push({ name: `refused ${index} ${step}`, state: refused.state });
  }
  return all;
}
export const fingerprint = (from) => installation.verifyManifest(from.application).manifestFingerprint;
export const requests = {
  install: (_, from) => botInstallRequest(from),
  update: ({ manifest, floor }, from) => botUpdateRequest(manifest.value, floor, from),
  rollback: ({ manifest, references }) => botRollbackRequest(manifest.value, references.previous.artifacts[0].manifestFingerprint),
  uninstall: ({ manifest, floor }) => botUninstallRequest(manifest.value, floor),
};
// The next operation in a new process.
export async function apply(state, operation, from = release) {
  const model = createBotModel(from, state);
  await run(model, operation, requests[operation](records(model), from));
  return model;
}
// The application manifests that the `current` and the `previous` records name.
export function pairs(model) {
  const session = installation.store.createServiceStore({ native: model.store.facade, roles, target: { component: 'bot' },
    platform: 'linux', architecture: 'x64' }).openReadOnly();
  try {
    return ['current', 'previous'].map((slot) => {
      const { value } = session.readManifest(slot);
      assert.equal(session.readResourceProof(slot).value?.resourceProof, value?.resourceProof, slot);
      return value?.applicationManifestFingerprint ?? null;
    });
  } finally { session.close(); }
}
// One release is installed and runs, and every record names it. A withdrawn update or rollback
// leaves the same, without a startup proof.
export async function assertInstalled(model, { current, previous, generation, floor, head = 'committed/observed', startup = true }, name) {
  const expected = [current, previous].map((item) => (item === null ? null : fingerprint(item)));
  const { references: [number, ...slots], ...left } = outcome(model);
  assert.deepEqual(left, { head, pending: false, manifest: true, resource: true, startup, tombstone: false,
    manual: false, floor, unit: 'final', link: true, running: true }, name);
  assert.deepEqual([number, ...slots.map((slot) => slot?.artifacts[0].manifestFingerprint ?? null)], [generation, ...expected, null], name);
  assert.deepEqual(pairs(model), expected, name);
  assert.ok(model.systemd.unit().includes(fingerprint(current)), name);
  // The process was started from this unit, not from the one of the other release.
  assert.equal(model.systemd.process.launch, /^ExecStart=(.*)$/m.exec(model.systemd.unit())[1], name);
  const status = await run(createBotModel(release, model.save()), 'status', botStatusRequest());
  assert.deepEqual([status.ownership, status.service, status.recovery, status.serviceGeneration], ['owned', 'running', 'clean', generation], name);
}
