import assert from 'node:assert/strict';
import test from 'node:test';
import { serviceKeyForTarget } from '@gjc-remote/shared/service-lifecycle-envelope';
import {
  createLinuxPackageAcquisitionInternal,
  createServiceAcquisition,
} from '../src/service-acquisition.js';

// No signing fixture or key material. All authority here is deliberately forged.
const candidate = Object.freeze({ manifest: Object.freeze({}), inspection: Object.freeze({}) });
const invalid = { code: 'SERVICE_ACQUISITION_INVALID', operation: 'create_service_acquisition' };

function forgedOptions(overrides = {}) {
  const calls = [];
  function unexpected() {
    calls.push('unexpected');
    throw new Error('untrusted callback');
  }
  const session = Object.freeze({
    component: 'daemon',
    serviceKey: serviceKeyForTarget({ component: 'daemon', hostId: 'acquisition fixture' }),
    platform: 'linux',
    architecture: 'x64',
    get writes() { return 7; },
    retainDeploymentEnvelope: unexpected,
    reserveApplicationSequence: unexpected,
    commitApplicationSequence: unexpected,
    readApplicationPublication: unexpected,
    planArtifactLocation: unexpected,
    installVerifiedPackage: unexpected,
    ...overrides,
  });
  const native = Object.freeze({
    open_service_artifact_source: unexpected,
    read_service_artifact_chunk: unexpected,
    close_service_handle: unexpected,
  });
  const source = Object.freeze({
    kind: 'offline',
    applicationManifestPath: '/offline/application.manifest.json',
    applicationSignaturePath: '/offline/application.manifest.json.sig',
    applicationArchivePath: '/offline/application.tar.gz',
  });
  return { options: { session, native, source }, calls, unexpected };
}

test('only store-issued package sessions bind; a frozen lookalike never opens a source or installs', () => {
  const { options, calls } = forgedOptions();
  assert.throws(() => createLinuxPackageAcquisitionInternal(options, candidate), {
    code: 'SERVICE_SCOPE_MISMATCH', operation: 'create_service_acquisition', writes: 7,
  });
  assert.deepEqual(calls, []);
});

test('the package route rejects legacy access, other targets and online sources before binding', () => {
  for (const overrides of [
    { installVerifiedPackage: undefined, openArtifactAccess: assert.fail },
    { architecture: 'arm64' },
    { component: 'bot', serviceKey: serviceKeyForTarget({ component: 'bot' }) },
  ]) {
    const { options, calls } = forgedOptions(overrides);
    assert.throws(() => createLinuxPackageAcquisitionInternal(options, candidate), { ...invalid, writes: 7 });
    assert.deepEqual(calls, []);
  }
  const { options } = forgedOptions();
  assert.throws(() => createLinuxPackageAcquisitionInternal({
    ...options, native: null, source: { kind: 'github-release', tag: 'v1.0.0' },
  }, candidate), { ...invalid, writes: 7 });
});

test('neither acquisition entrypoint accepts caller proof selection or callback plans', () => {
  const { options, calls, unexpected } = forgedOptions({ openArtifactAccess: assert.fail });
  const plan = {
    candidate, consume: unexpected, verify: unexpected, checkpoint: unexpected,
    captureLimit: unexpected, captureBudget: 1,
  };
  for (const value of [null, plan, { ...candidate, verify: unexpected },
    { get manifest() { return unexpected(); }, inspection: candidate.inspection },
    new Proxy(candidate, { ownKeys: unexpected }),
  ]) {
    assert.throws(() => createLinuxPackageAcquisitionInternal(options, value), { ...invalid, writes: 0 });
  }
  assert.throws(() => createLinuxPackageAcquisitionInternal(options, candidate, unexpected), invalid);
  assert.throws(() => createServiceAcquisition(options, candidate), invalid);
  assert.throws(() => createServiceAcquisition({ ...options, candidate }), invalid);
  assert.deepEqual(calls, []);
});
