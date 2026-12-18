import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { canonicalJsonBytes as encode } from '@gjc-remote/shared/strict-json';
import { capabilities, capabilitySignatures, contractRevision } from '../src/capabilities.js';
import { CONTROLLER_NATIVE_PURPOSE, controllerNativeContract, controllerNativeSignaturePreimage } from '../src/service-controller-native-provenance.js';
import {
  SUCCESSOR_NATIVE_PURPOSE, assertSuccessorNativeExports, successorNativeContract,
  successorNativeSignaturePreimage, verifySuccessorNativeBuildManifest as verify,
} from '../src/service-successor-native-provenance.js';

// Written out independently of the module so a drifted contract cannot validate itself.
const contract = {
  contractVersion: 5, contractRevision: 3, napi: 8, successorSessionVersion: 2,
  capabilities: [
    'open_successor_control',
    'acquire_successor_lock',
    'close_service_handle',
    'open_successor_artifact_root',
    'open_service_directory',
    'read_service_file',
    'list_service_directory',
    'publish_service_file_atomic',
    'remove_service_object_exact',
    'begin_service_artifact_write',
    'write_service_artifact_chunk',
    'finish_service_artifact_write',
    'seal_service_directory',
    'publish_service_directory_no_replace',
    'open_service_external_root',
    'read_service_external_object',
    'read_file_facts_no_follow',
    'verify_exact_service_acl',
    'open_linux_service_scope',
    'read_linux_service_object',
    'publish_linux_service_object',
    'remove_linux_service_object',
    'read_boot_id',
    'read_process_facts',
    'read_linux_service_cgroup',
  ],
  capabilitySignatures: {
    open_successor_control: ['roles', 'expectedBinding'],
    acquire_successor_lock: ['rootHandle', 'scope', 'serviceKey', 'expectedPair'],
    close_service_handle: ['handle'],
    open_successor_artifact_root: ['controlRootHandle', 'rootKind'],
    open_service_directory: ['parentHandle', 'name', 'access', 'expectedIdentity', 'lockHandle'],
    read_service_file: ['parentHandle', 'name', 'maxBytes'],
    list_service_directory: ['directoryHandle', 'maxEntries', 'lockHandle'],
    publish_service_file_atomic: ['parentHandle', 'name', 'bytes', 'expected', 'lockHandle'],
    remove_service_object_exact: ['parentHandle', 'name', 'expected', 'lockHandle'],
    begin_service_artifact_write: ['parentHandle', 'name', 'expectedSize', 'expectedSha256', 'artifactLockHandle'],
    write_service_artifact_chunk: ['writerHandle', 'expectedOffset', 'bytes'],
    finish_service_artifact_write: ['writerHandle', 'finalProfile'],
    seal_service_directory: ['directoryHandle', 'expectedIdentity', 'artifactLockHandle'],
    publish_service_directory_no_replace: ['source', 'destinationParent', 'name', 'expectedSourceIdentity', 'artifactLockHandle'],
    open_service_external_root: ['absolutePath', 'profile', 'roles'],
    read_service_external_object: ['externalRootHandle', 'relativePath', 'mode', 'maxBytes'],
    read_file_facts_no_follow: ['path', 'maxBytes'],
    verify_exact_service_acl: ['path', 'roles', 'profile'],
    open_linux_service_scope: ['roles', 'serviceKey', 'access'],
    read_linux_service_object: ['scopeHandle', 'objectKind'],
    publish_linux_service_object: ['scopeHandle', 'objectKind', 'bytes', 'expected', 'lockHandle'],
    remove_linux_service_object: ['scopeHandle', 'objectKind', 'expected', 'lockHandle'],
    read_boot_id: [],
    read_process_facts: ['pid'],
    read_linux_service_cgroup: ['cgroupPath'],
  },
};
const purpose = 'gjc.successor.controller-native/v1';
const invalid = { code: 'SUCCESSOR_NATIVE_PROVENANCE_INVALID' };
const hash = (value) => createHash('sha256').update(value).digest('hex');
const packageBytes = readFileSync(new URL('../package.json', import.meta.url));
const addonBytes = Buffer.from('inert successor fixture');
const sourceTreeSha256 = hash('independently reviewed tree');
const pair = generateKeyPairSync('ed25519');
const der = pair.publicKey.export({ format: 'der', type: 'spki' });
const keyId = 'successor-test';
const key = { keyId, algorithm: 'ed25519', publicKeySpki: der.toString('base64') };
const policy = {
  schemaVersion: 1, purpose: 'gjc.successor.controller-native-policy/v1', authorizedPurpose: purpose,
  platform: 'linux', architecture: 'x64', sourceTreeSha256, keys: [key],
};
const manifest = {
  ...contract, package: '@gjc-remote/native-control', version: '2.1.0', platform: 'linux', arch: 'x64',
  addon: 'native_successor_controller.node', sourceTreeSha256, sha256: hash(addonBytes),
};
const signature = { schemaVersion: 1, purpose, platform: 'linux', architecture: 'x64', keyId, algorithm: 'ed25519', signature: '' };

// Independently construct the signed bytes so even malformed candidates have a valid signature.
function candidate({ m = manifest, p = policy, s = signature, signer = pair.privateKey, domain = 'GJC-SUCCESSOR-CONTROLLER-NATIVE-V1' } = {}) {
  const manifestBytes = encode(m), policyBytes = encode(p);
  const preimage = Buffer.concat([Buffer.from(`${domain}\0`), encode({
    purpose, policySha256: hash(policyBytes), manifestSha256: hash(manifestBytes),
    platform: 'linux', architecture: 'x64', keyId: s.keyId, algorithm: 'ed25519',
  })]);
  const signatureBytes = encode({ ...s, signature: sign(null, preimage, signer).toString('base64') });
  return { manifestBytes, policyBytes, signatureBytes, packageBytes, addonBytes,
    expectedSourceTreeSha256: sourceTreeSha256, expectedPolicySha256: hash(policyBytes), expectedSigningKeyFingerprint: hash(der) };
}

test('successor-only domain and frozen receipt attest bytes, never activation', () => {
  assert.equal(SUCCESSOR_NATIVE_PURPOSE, purpose);
  assert.deepEqual(successorNativeContract, contract);
  const input = candidate();
  const preimage = successorNativeSignaturePreimage(input.manifestBytes, input.policyBytes, signature);
  assert.equal(sign(null, preimage, pair.privateKey).toString('base64'), JSON.parse(input.signatureBytes).signature);
  const receipt = verify(input);
  assert.ok(Object.isFrozen(receipt));
  assert.deepEqual(receipt, { purpose, platform: 'linux', architecture: 'x64', manifestSha256: hash(input.manifestBytes),
    policySha256: hash(input.policyBytes), addonSha256: hash(addonBytes), sourceTreeSha256,
    signingKeyFingerprint: hash(der), activation: 'not-authorized' });
});

test('each external pin is mandatory, including against fully re-signed substitutions', () => {
  const input = candidate();
  for (const name of ['expectedSourceTreeSha256', 'expectedPolicySha256', 'expectedSigningKeyFingerprint']) {
    const missing = { ...input };
    delete missing[name];
    assert.throws(() => verify(missing), invalid);
    assert.throws(() => verify({ ...input, [name]: hash('other') }), invalid);
  }
  const other = generateKeyPairSync('ed25519');
  const otherKey = { ...key, publicKeySpki: other.publicKey.export({ format: 'der', type: 'spki' }).toString('base64') };
  assert.throws(() => verify(candidate({ p: { ...policy, keys: [otherKey] }, signer: other.privateKey })), invalid);
  const replacement = { sourceTreeSha256: hash('unreviewed') };
  assert.throws(() => verify(candidate({ m: { ...manifest, ...replacement }, p: { ...policy, ...replacement } })), invalid);
  const renamed = { keyId: 'successor-renamed' };
  const altered = candidate({ p: { ...policy, keys: [{ ...key, ...renamed }] }, s: { ...signature, ...renamed } });
  assert.throws(() => verify({ ...altered, expectedPolicySha256: input.expectedPolicySha256 }), invalid);
});

test('wrong purpose, key ID, algorithm, trust schema or controller signature cannot transfer', () => {
  const g1 = { ...policy, purpose: 'gjc.first-install.controller-native-policy/v1', authorizedPurpose: CONTROLLER_NATIVE_PURPOSE };
  const envelope = { ...signature, purpose: CONTROLLER_NATIVE_PURPOSE };
  const input = candidate();
  const g1Bytes = controllerNativeSignaturePreimage(input.manifestBytes, encode(g1), envelope);
  const signed = sign(null, g1Bytes, pair.privateKey).toString('base64');
  assert.throws(() => verify({ ...input, signatureBytes: encode({ ...signature, signature: signed }) }), invalid);
  assert.throws(() => verify(candidate({ domain: 'GJC-FIRST-INSTALL-CONTROLLER-NATIVE-V1' })), invalid);
  for (const id of ['inert-controller-model', 'release', 'successor-', 'successor-test/extra']) {
    assert.throws(() => verify(candidate({ p: { ...policy, keys: [{ ...key, keyId: id }] }, s: { ...signature, keyId: id } })), invalid);
  }
  for (const patch of [{ purpose: g1.purpose }, { authorizedPurpose: g1.authorizedPurpose }, { platform: 'win32' },
    { architecture: 'arm64' }, { keys: [key, key] }, { keys: [{ ...key, algorithm: 'p256' }] },
    { keys: [{ ...key, publicKeySpki: key.publicKeySpki + '=' }] }, { dev: true }]) {
    assert.throws(() => verify(candidate({ p: { ...policy, ...patch } })), invalid);
  }
  for (const patch of [envelope, { architecture: 'arm64' }, { keyId: 'successor-other' }, { algorithm: 'p256' }, { dev: true }]) {
    assert.throws(() => verify(candidate({ s: { ...signature, ...patch } })), invalid);
  }
});

test('exact signed manifest, native 2.1.0 package, canonical envelopes and observed payload are required', () => {
  const input = candidate();
  for (const patch of [{ ...controllerNativeContract }, { addon: 'native_control.node' }, { arch: 'arm64' },
    { platform: 'win32' }, { version: '2.0.0' }, { sourceTreeSha256: hash('different') }, { sha256: hash('wrong payload') },
    { capabilities: [...contract.capabilities].reverse() }, { successorSessionVersion: 1 }, { extra: true }]) {
    assert.throws(() => verify(candidate({ m: { ...manifest, ...patch } })), invalid);
  }
  for (const patch of [{ name: 'other' }, { version: '2.0.0' }, { nativeControlContract: contract }]) {
    assert.throws(() => verify({ ...input, packageBytes: encode({ ...JSON.parse(packageBytes), ...patch }) }), invalid);
  }
  for (const name of ['manifestBytes', 'signatureBytes', 'policyBytes', 'addonBytes']) {
    assert.throws(() => verify({ ...input, [name]: Buffer.concat([input[name], Buffer.from(' ')]) }), invalid);
  }
  for (const bad of [Buffer.alloc(0), Buffer.from(new SharedArrayBuffer(12)), new Proxy(addonBytes, {})]) {
    assert.throws(() => verify({ ...input, addonBytes: bad }), invalid);
  }
  const envelope = JSON.parse(input.signatureBytes);
  for (const bad of ['', envelope.signature + '=', Buffer.alloc(64).toString('base64')]) {
    assert.throws(() => verify({ ...input, signatureBytes: encode({ ...envelope, signature: bad }) }), invalid);
  }
});

const names = [...contract.capabilities, 'native_control_contract'];
function addon(report = structuredClone(contract), order = names) {
  const raw = {};
  for (const name of order) Object.defineProperty(raw, name, { configurable: true, writable: true,
    value: name === 'native_control_contract' ? () => report : () => assert.fail('control method called') });
  return raw;
}

test('raw exports are precisely the 26 ordered, non-enumerable, distinct synchronous functions', () => {
  assertSuccessorNativeExports(addon());
  for (const name of names) {
    const missing = addon();
    delete missing[name];
    assert.throws(() => assertSuccessorNativeExports(missing), invalid);
    for (const descriptor of [{ enumerable: true }, { get: () => () => {} }, { value: 1 }, { value: async () => {} },
      { value: function* () {} }, { value: new Proxy(() => {}, {}) }]) {
      assert.throws(() => assertSuccessorNativeExports(Object.defineProperty(addon(), name, descriptor)), invalid);
    }
  }
  const alias = addon();
  alias.open_successor_control = alias.acquire_successor_lock;
  for (const raw of [alias, addon(contract, [...names].reverse()), new Proxy(addon(), {}),
    Object.defineProperty(addon(), Symbol(), { value: true }), Object.assign(addon(), { begin_install_v3() {} }),
    ...['terminate_linux_service_cgroup', 'open_service_root', 'acquire_service_lock', 'set_exact_service_acl',
      'open_service_artifact_reader', 'read_service_artifact_chunk', 'open_service_artifact_source',
      'enumerate_process_tree'].map((name) => Object.assign(addon(), { [name]() {} }))]) {
    assert.throws(() => assertSuccessorNativeExports(raw), invalid);
  }
});

test('report cannot swap functions or change descriptors during inspection', () => {
  for (const name of names) {
    const raw = addon();
    raw.native_control_contract = () => { raw[name] = () => {}; return contract; };
    assert.throws(() => assertSuccessorNativeExports(raw), invalid);
    raw.native_control_contract = () => { Object.defineProperty(raw, name, { enumerable: true }); return contract; };
    assert.throws(() => assertSuccessorNativeExports(raw), invalid);
  }
});

test('live reports reject generic and controller contracts, hidden properties, reordered fields and sparse arrays', () => {
  const generic = { contractVersion: 5, contractRevision, napi: 8, capabilities, capabilitySignatures };
  let accessed = false;
  for (const report of [generic, controllerNativeContract, { ...contract, contractRevision: 2 },
    Object.fromEntries(Object.entries(contract).reverse()), new Proxy(contract, {}),
    Object.defineProperty(structuredClone(contract), 'contractVersion', { get() { accessed = true; return 5; } }),
    { ...contract, capabilities: [...contract.capabilities].reverse() },
    { ...contract, capabilities: Object.defineProperty([...contract.capabilities], Symbol(), { value: 0 }) },
    { ...contract, capabilities: new Array(contract.capabilities.length) },
    { ...contract, capabilitySignatures: { ...contract.capabilitySignatures, open_successor_control: ['expectedBinding', 'roles'] } },
    { ...contract, capabilitySignatures: Object.create(contract.capabilitySignatures) }]) {
    assert.throws(() => assertSuccessorNativeExports(addon(report)), invalid);
  }
  assert.equal(accessed, false);
});

test('contract tracks every export, rejects a dropped capability, a changed signature and the previous session version', () => {
  assert.equal(successorNativeContract.capabilities.length, 25);
  assert.equal(Object.keys(successorNativeContract.capabilitySignatures).length, 25);
  const dropped = { ...contract, capabilities: contract.capabilities.slice(0, -1) };
  assert.throws(() => assertSuccessorNativeExports(addon(dropped)), invalid);
  assert.throws(() => assertSuccessorNativeExports(addon({ ...contract, successorSessionVersion: 1 })), invalid);
  const { read_boot_id: _omitted, ...rest } = contract.capabilitySignatures;
  assert.throws(() => assertSuccessorNativeExports(addon({ ...contract, capabilitySignatures: rest })), invalid);
  assert.throws(() => assertSuccessorNativeExports(addon({ ...contract,
    capabilitySignatures: { ...contract.capabilitySignatures, read_boot_id: ['unexpected'] } })), invalid);
});
