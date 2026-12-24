import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { canonicalJsonBytes } from '../../shared/strict-json.js';
import { createLinuxSuccessorDelegationConsumerInternal } from '../../native-control/src/service-linux-successor-delegation.js';
import {
  renderLinuxSuccessorManagementInstallationInternal,
  validateLinuxSuccessorManagementPreparationInternal,
} from '../prepare-linux-successor-management.mjs';

const LIMITS = { maxBytes: 256 * 1024, maxDepth: 32, maxNodes: 100_000 };
const machineId = '1'.repeat(32);
const bootId = '11111111-2222-3333-4444-555555555555';
const reviewedCopySha256 = 'a'.repeat(64);
const anchorFingerprint = 'b'.repeat(64);
const journalFingerprint = 'c'.repeat(64);
const hash = bytes => createHash('sha256').update(bytes).digest('hex');

const roles = Object.freeze({
  management: Object.freeze({ kind: 'uid', value: 'uid:1000' }),
  bot: Object.freeze({ kind: 'uid', value: 'uid:999' }),
  recovery: Object.freeze({ kind: 'uid', value: 'uid:995' }),
  daemon: Object.freeze({ kind: 'uid', value: 'uid:997' }),
  system: Object.freeze({ kind: 'uid', value: 'uid:0' }),
});

function request(operation, overrides = {}) {
  const base = {
    schemaVersion: 1,
    target: { component: 'daemon', hostId: 'gjc-first-install-daemon' },
    roles,
    expected: operation === 'recover'
      ? { transactionId: 'tx-240-g002', journalFingerprint }
      : { serviceGeneration: 1, resourceProof: 'd'.repeat(64), currentManifestFingerprint: 'e'.repeat(64),
        applicationSequenceFloor: 15 },
    acceptServiceDisruption: true,
  };
  if (operation === 'update') base.source = {
    kind: 'offline',
    applicationManifestPath: '/opt/gjc-successor/sources/2/gjc-remote-service-linux-x64.manifest.json',
    applicationSignaturePath: '/opt/gjc-successor/sources/2/gjc-remote-service-linux-x64.manifest.json.sig',
    applicationArchivePath: '/opt/gjc-successor/sources/2/gjc-remote-service-0.4.0-rc.16-linux-x64.tar.gz',
  };
  if (operation === 'rollback') {
    base.expected.serviceGeneration = 2;
    base.expected.applicationSequenceFloor = 16;
    base.expected.predecessorManifestFingerprint = 'a'.repeat(64);
  }
  return { ...base, ...overrides };
}

function setup(operation = 'update', overrides = {}) {
  const delegatedRequest = request(operation, overrides.request);
  const delegation = {
    schemaVersion: 1,
    kind: 'linux-successor-management-delegation-v1',
    operation,
    request: delegatedRequest,
    anchorFingerprint,
    bootId,
    machineId,
    transactionId: 'tx-240-g002',
    transactionNonce: '2'.repeat(32),
    managementCopySha256: reviewedCopySha256,
    stopPoint: operation === 'update' ? (overrides.stopPoint ?? 'R1') : (overrides.stopPoint ?? 'none'),
  };
  const delegationBytes = canonicalJsonBytes(delegation, LIMITS);
  const preparation = {
    schemaVersion: 1,
    kind: 'linux-successor-management-preparation-v1',
    reviewedCopyPath: '/opt/gjc-management-source/g002',
    reviewedCopySha256,
    outputCopyPath: '/opt/gjc-management-new/g002',
    delegationPath: '/etc/gjc-remote/delegations/g002.json',
    delegationSha256: hash(delegationBytes),
    consumptionDirectory: '/var/lib/gjc-remote/successor/delegations-consumed',
  };
  return { preparation, delegation, delegationBytes, preparationBytes: canonicalJsonBytes(preparation, LIMITS) };
}

function validate(setupValue) {
  return validateLinuxSuccessorManagementPreparationInternal({
    preparationBytes: setupValue.preparationBytes,
    delegationBytes: setupValue.delegationBytes,
    machineId,
    bootId,
  });
}

test('validates an externally pinned canonical update delegation only at R1 or R2', () => {
  for (const stopPoint of ['R1', 'R2']) {
    const fixture = setup('update', { stopPoint });
    const pins = validate(fixture);
    assert.equal(pins.operation, 'update');
    assert.equal(pins.delegation.stopPoint, stopPoint);
    assert.equal(pins.delegation.anchorFingerprint, anchorFingerprint);
    assert.equal(pins.delegation.machineId, machineId);
    assert.equal(pins.delegation.bootId, bootId);
    assert.equal(pins.delegation.transactionId, fixture.delegation.transactionId);
    assert.equal(pins.delegation.transactionNonce, fixture.delegation.transactionNonce);
    assert.equal(pins.delegation.managementCopySha256, reviewedCopySha256);
    assert.equal(pins.requestSha256, hash(canonicalJsonBytes(fixture.delegation.request, LIMITS)));
  }
});

test('only fixed B sources are accepted and rollback and uninstall cannot request handover', () => {
  assert.throws(() => validate(setup('update', { request: { source: { kind: 'github-release', tag: 'v1.0.0' } } })));
  for (const operation of ['rollback', 'uninstall']) {
    const pins = validate(setup(operation));
    assert.equal(pins.operation, operation);
    assert.equal(pins.delegation.stopPoint, 'none');
    for (const stopPoint of ['R1', 'R2']) assert.throws(() => validate(setup(operation, { stopPoint })));
  }
});

test('recovery requires a separate `none` delegation, exact transaction and accepted disruption', () => {
  const fixture = setup('recover');
  const pins = validate(fixture);
  assert.equal(pins.operation, 'recover');
  assert.equal(pins.delegation.stopPoint, 'none');
  assert.equal(pins.delegation.request.acceptServiceDisruption, true);
  assert.equal(pins.delegation.request.expected.transactionId, pins.delegation.transactionId);

  for (const invalid of [
    setup('recover', { stopPoint: 'R1' }),
    setup('recover', { request: { acceptServiceDisruption: false } }),
    setup('recover', { request: { expected: { transactionId: 'other-transaction', journalFingerprint } } }),
  ]) {
    assert.throws(() => validate(invalid));
  }
});

test('rejects changed external hash, source-copy pin, machine, boot and noncanonical bytes', () => {
  const fixture = setup('update');
  for (const invalid of [
    { ...fixture, preparation: { ...fixture.preparation, delegationSha256: 'f'.repeat(64) },
      preparationBytes: canonicalJsonBytes({ ...fixture.preparation, delegationSha256: 'f'.repeat(64) }, LIMITS) },
    { ...fixture, preparation: { ...fixture.preparation, reviewedCopySha256: '9'.repeat(64) },
      preparationBytes: canonicalJsonBytes({ ...fixture.preparation, reviewedCopySha256: '9'.repeat(64) }, LIMITS) },
    { ...fixture, delegationBytes: Buffer.from(`${fixture.delegationBytes.toString('utf8')} `) },
  ]) assert.throws(() => validate(invalid));

  assert.throws(() => validateLinuxSuccessorManagementPreparationInternal({
    preparationBytes: fixture.preparationBytes, delegationBytes: fixture.delegationBytes,
    machineId: '0'.repeat(32), bootId,
  }));
  assert.throws(() => validateLinuxSuccessorManagementPreparationInternal({
    preparationBytes: fixture.preparationBytes, delegationBytes: fixture.delegationBytes,
    machineId, bootId: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
  }));
});

test('renders a fixed adapter-to-host slot with frozen management options and no env/CLI authority input', () => {
  const fixture = setup('update', { stopPoint: 'R2' });
  const pins = validate(fixture);
  const source = renderLinuxSuccessorManagementInstallationInternal({
    config: pins.config,
    delegation: pins.delegation,
    operation: pins.operation,
    requestSha256: pins.requestSha256,
  });
  assert.match(source, /createLinuxSuccessorDelegationConsumerInternal/);
  assert.match(source, /createLinuxSuccessorInstallationSelectorInternal/);
  assert.match(source, /createLinuxSuccessorExecutionHost\(fields\.hostOptions\)/);
  assert.match(source, /createManagementOptions\(Object\.freeze\(\{ operation: pins\.operation, delegation: consumer \}\)\)/);
  assert.match(source, /invocation: fields\.invocation/);
  assert.match(source, /export const linuxSuccessorInstallation = Object\.freeze\(select\)/);
  assert.doesNotMatch(source, /process\.(?:env|argv)/);
});

test('consumer construction is inert and binds the exact operation and request digest', () => {
  const fixture = setup('update', { stopPoint: 'R1' });
  const pins = validate(fixture);
  const consumer = createLinuxSuccessorDelegationConsumerInternal({
    delegationPath: fixture.preparation.delegationPath,
    consumptionDirectory: fixture.preparation.consumptionDirectory,
    delegationSha256: fixture.preparation.delegationSha256,
    delegation: pins.delegation,
  });
  assert.deepEqual(Reflect.ownKeys(consumer), ['binding', 'consume']);
  assert.equal(Object.isFrozen(consumer), true);
  assert.equal(Object.isFrozen(consumer.binding), true);
  assert.deepEqual(consumer.binding, { operation: 'update', requestSha256: pins.requestSha256 });
  assert.equal(Object.isFrozen(consumer.consume), true);
});

test('the render API refuses operation, request and delegation pins that do not agree', () => {
  const fixture = setup('update');
  const pins = validate(fixture);
  assert.throws(() => renderLinuxSuccessorManagementInstallationInternal({
    config: pins.config, delegation: pins.delegation, operation: 'recover', requestSha256: pins.requestSha256,
  }));
  assert.throws(() => renderLinuxSuccessorManagementInstallationInternal({
    config: pins.config, delegation: pins.delegation, operation: pins.operation, requestSha256: 'f'.repeat(64),
  }));
});
