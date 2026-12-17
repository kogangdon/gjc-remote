import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import {
  encodeServiceStatusNativeMetadata,
  parseServiceStatusNativeManifest,
  parseServiceStatusNativePolicy,
  parseServiceStatusNativeSignature,
  validateServiceStatusNativeManifest,
  validateServiceStatusNativePolicy,
  validateServiceStatusNativeSignature,
  serviceStatusNativeSignaturePreimage,
  verifyServiceStatusNativeMetadata,
} from '../src/service-status-native-provenance.js';

const P = 'gjc.service-status.private-native/v1';
const MAX = 16777216;
const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const invalid = (error) => /^PRIVATE_NATIVE_[A-Z0-9_]+$/.test(error.code) && error.message === error.code && error.operation === 'verify_installed_service_status_native' && error.writes === 0;
// Public RFC 8032 section 7.1 public key ONLY, wrapped in SPKI DER. No
// private scalar, signatures, installed policy, or successful auth vectors.
const ED = Buffer.from('302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', 'hex');
// Public response point from RFC 5903 section 8.1, SPKI prime256v1.
const EC = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d03010703420004' +
  'd12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63' +
  '56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab', 'hex');
// Public initiator point from RFC 5903 section 8.2; WRONG curve for p256.
const EC384 = Buffer.from('3076301006072a8648ce3d020106052b8104002203620004' +
  '667842d7d180ac2cde6f74f37551f55755c7645c20ef73e31634fe72b4c55ee6de3ac808acb4bdb4c88732aee95f41aa' +
  '9482ed1fc0eeb9cafc4984625ccfc23f65032149e0e144ada024181535a0f38eeb9fcff3c2c947dae69b4c634573a81c', 'hex');
function manifest(architecture = 'x64') {
  return parseServiceStatusNativeManifest(encodeServiceStatusNativeMetadata({ architecture, bridgeBytes: Buffer.from('inert bridge'), hostBytes: Buffer.from('inert host') }));
}
function policy() {
  const m = manifest();
  return {
    schemaVersion: 1, purpose: 'gjc.service-status.private-native-policy/v1', authorizedPurpose: P,
    package: '@gjc-remote/native-control', packageVersion: '2.1.0', platform: 'linux', architectures: ['arm64', 'x64'],
    artifacts: m.artifacts.map(({ size, sha256, ...identity }) => identity),
    keys: [{ keyId: 'rfc-public-parser-only', algorithm: 'ed25519', publicKeySpki: ED.toString('base64') }],
  };
}
// Intentionally INVALID zero bytes, never a manufactured valid signature.
function signature(algorithm = 'ed25519', length = 64) {
  return { schemaVersion: 1, purpose: P, keyId: 'rfc-public-parser-only', algorithm, signature: Buffer.alloc(length).toString('base64') };
}
function mutable(value) { return JSON.parse(JSON.stringify(value)); }
function deeplyFrozen(value) {
  assert.ok(Object.isFrozen(value));
  for (const child of Object.values(value)) if (child && typeof child === 'object') deeplyFrozen(child);
}

test('unsigned encoder has exact identities, actual hashes, canonical output and frozen parsed records', () => {
  for (const architecture of ['arm64', 'x64']) {
    const bridgeBytes = Buffer.from('inert bridge'); const hostBytes = Buffer.from('inert host');
    const bytes = encodeServiceStatusNativeMetadata({ architecture, bridgeBytes, hostBytes });
    const m = parseServiceStatusNativeManifest(bytes);
    assert.deepEqual(bytes, canonicalJsonBytes(m));
    assert.equal(m.arch, architecture);
    assert.equal(m.artifacts[0].sha256, hash(bridgeBytes));
    assert.equal(m.artifacts[1].sha256, hash(hostBytes));
    assert.equal(m.artifacts[0].size, bridgeBytes.length);
    assert.equal(m.artifacts[1].size, hostBytes.length);
    assert.deepEqual(m.artifacts[0].exports, ['monotonicNs', 'createBridge', 'createSealedFile']);
    assert.deepEqual(Object.keys(m), ['schemaVersion', 'purpose', 'package', 'packageVersion', 'platform', 'arch', 'artifacts']);
    assert.equal(Object.hasOwn(m, 'sourceCommit'), false);
    assert.equal(Object.hasOwn(m, 'authenticated'), false);
    deeplyFrozen(m);
    bridgeBytes.fill(0); hostBytes.fill(0);
    assert.equal(parseServiceStatusNativeManifest(bytes).artifacts[0].sha256, hash(Buffer.from('inert bridge')));
  }
});

test('encoder covers zero/minimum/maximum/over-limit for each artifact and 32MiB pair', () => {
  const one = Buffer.from([0]); const maximum = Buffer.alloc(MAX, 7);
  for (const [bridgeBytes, hostBytes] of [[one, one], [maximum, one], [one, maximum], [maximum, maximum]]) {
    const m = parseServiceStatusNativeManifest(encodeServiceStatusNativeMetadata({ architecture: 'x64', bridgeBytes, hostBytes }));
    assert.equal(m.artifacts[0].size, bridgeBytes.length);
    assert.equal(m.artifacts[1].size, hostBytes.length);
    assert.equal(m.artifacts[0].sha256, hash(bridgeBytes));
    assert.equal(m.artifacts[1].sha256, hash(hostBytes));
  }
  for (const bad of [Buffer.alloc(0), Buffer.alloc(MAX + 1), new Uint8Array(1), Buffer.from(new SharedArrayBuffer(1)), new Proxy(one, {})]) {
    for (const kind of ['bridgeBytes', 'hostBytes']) assert.throws(() => encodeServiceStatusNativeMetadata({ architecture: 'x64', bridgeBytes: one, hostBytes: one, [kind]: bad }), invalid);
  }
  for (const architecture of ['', 'linux', 'ia32', null, {}, 'x64\n']) assert.throws(() => encodeServiceStatusNativeMetadata({ architecture, bridgeBytes: one, hostBytes: one }), invalid);
});

test('all caller record/array boundaries reject accessors, inherited/hidden/symbol/extra/sparse/proxy properties before canonicalization', () => {
  let invoked = 0;
  const getter = { enumerable: true, get() { invoked += 1; throw new Error('must not run'); } };
  const m = mutable(manifest());
  const mutations = [
    (v) => Object.defineProperty(v, 'arch', getter),
    (v) => Object.setPrototypeOf(v, null),
    (v) => Object.defineProperty(v, 'arch', { enumerable: false }),
    (v) => { v[Symbol('extra')] = true; },
    (v) => { v.extra = 1; },
    (v) => Object.defineProperty(v.artifacts, '0', getter),
    (v) => { delete v.artifacts[1]; },
    (v) => { v.artifacts.extra = true; },
    (v) => Object.setPrototypeOf(v.artifacts, null),
    (v) => Object.defineProperty(v.artifacts[0], 'size', getter),
    (v) => Object.defineProperty(v.artifacts[0].exports, '0', getter),
    (v) => { v.artifacts = new Proxy(v.artifacts, {}); },
  ];
  for (const mutate of mutations) { const value = mutable(m); mutate(value); assert.throws(() => validateServiceStatusNativeManifest(value), invalid); }
  const input = { architecture: 'x64', bridgeBytes: Buffer.from('b'), hostBytes: Buffer.from('h') };
  Object.defineProperty(input, 'bridgeBytes', getter);
  assert.throws(() => encodeServiceStatusNativeMetadata(input), invalid);
  assert.throws(() => validateServiceStatusNativeManifest(new Proxy(m, {})), invalid);
  const p = policy(); Object.defineProperty(p.keys[0], 'publicKeySpki', getter);
  assert.throws(() => validateServiceStatusNativePolicy(p), invalid);
  const s = signature(); Object.defineProperty(s, 'signature', getter);
  assert.throws(() => validateServiceStatusNativeSignature(s), invalid);
  assert.equal(invoked, 0);
});

test('manifest schema rejects scope/identity/order/length/hash/native-authority additions', () => {
  const edits = [
    (v) => { v.schemaVersion = 2; }, (v) => { v.purpose = 'workload'; },
    (v) => { v.package = 'native_control'; }, (v) => { v.packageVersion = '2.0.0'; },
    (v) => { v.platform = 'win32'; }, (v) => { v.arch = 'riscv64'; },
    (v) => { v.artifacts.reverse(); }, (v) => { v.artifacts.push(v.artifacts[0]); },
    (v) => { v.artifacts[0].napi = 9; }, (v) => { v.artifacts[0].exports.reverse(); },
    (v) => { v.artifacts[0].exports.push('canonicalNativeAuthority'); },
    (v) => { v.artifacts[1].productExtension = 'exe'; },
    (v) => { v.artifacts[0].contractVersion = 5; }, (v) => { v.artifacts[1].capabilities = []; },
  ];
  for (const edit of edits) { const m = mutable(manifest()); edit(m); assert.throws(() => validateServiceStatusNativeManifest(m), invalid); }
  for (const n of [0, -1, MAX + 1, 1.5, Number.MAX_SAFE_INTEGER + 1, NaN, Infinity, '1']) {
    for (const index of [0, 1]) { const m = mutable(manifest()); m.artifacts[index].size = n; assert.throws(() => validateServiceStatusNativeManifest(m), invalid); }
  }
  for (const sha of ['', 'A'.repeat(64), 'a'.repeat(63), 'a'.repeat(65), 'a'.repeat(64) + '\n']) {
    const m = mutable(manifest()); m.artifacts[0].sha256 = sha; assert.throws(() => validateServiceStatusNativeManifest(m), invalid);
  }
});

test('canonical parsers reject duplicate keys, controls, BOM, invalid UTF8, whitespace, depth/nodes and byte bounds', () => {
  for (const [parser, value, maximum] of [[parseServiceStatusNativeManifest, manifest(), 4096], [parseServiceStatusNativePolicy, policy(), 16384], [parseServiceStatusNativeSignature, signature(), 2048]]) {
    const bytes = canonicalJsonBytes(value);
    deeplyFrozen(parser(bytes));
    for (const input of [Buffer.concat([bytes, Buffer.from('\n')]), Buffer.concat([Buffer.from(' '), bytes]),
      Buffer.from('{"schemaVersion":1,"schemaVersion":1}'), Buffer.from([0xff]), Buffer.concat([Buffer.from([239, 187, 191]), bytes]),
      Buffer.from('{"x":"\\u0000"}'), Buffer.from('{"x":"\\ud800"}'), Buffer.alloc(maximum + 1, 32),
      Buffer.from('['.repeat(10) + '0' + ']'.repeat(10)), Buffer.from('[' + Array(300).fill('0').join(',') + ']'),
      Buffer.from('{"schemaVersion":-0}'), Buffer.from('{"schemaVersion":1.0}')]) assert.throws(() => parser(input), invalid);
  }
});

test('DER-SPKI parser accepts public RFC Ed25519/P256 data, rejects PEM/noncanonical DER/base64/type/curve/duplicates', () => {
  deeplyFrozen(parseServiceStatusNativePolicy(canonicalJsonBytes(policy())));
  const ec = policy(); ec.keys[0].algorithm = 'p256'; ec.keys[0].publicKeySpki = EC.toString('base64');
  deeplyFrozen(validateServiceStatusNativePolicy(ec));
  for (const publicKeySpki of ['', 'AA', 'AA==\n', 'AB==', '====', '-_==', Buffer.alloc(257).toString('base64'),
    '-----BEGIN PUBLIC KEY-----', Buffer.concat([ED, Buffer.from([0])]).toString('base64'), Buffer.from('0000', 'hex').toString('base64')]) {
    const p = policy(); p.keys[0].publicKeySpki = publicKeySpki;
    assert.throws(() => validateServiceStatusNativePolicy(p), invalid);
  }
  for (const [algorithm, der] of [['p256', ED], ['ed25519', EC], ['p256', EC384]]) {
    const p = policy(); p.keys[0].algorithm = algorithm; p.keys[0].publicKeySpki = der.toString('base64');
    assert.throws(() => validateServiceStatusNativePolicy(p), invalid);
  }
  // BER long-form length encoding is not canonical DER even if Node accepts it.
  const ber = Buffer.concat([Buffer.from([0x30, 0x81, ED[1]]), ED.subarray(2)]);
  const noncanonical = policy(); noncanonical.keys[0].publicKeySpki = ber.toString('base64');
  assert.throws(() => validateServiceStatusNativePolicy(noncanonical), invalid);
  for (const edit of [
    (p) => { p.keys[0].publicKeyPem = 'public'; },
    (p) => { p.keys.push({ ...p.keys[0] }); },
    (p) => { p.keys.push({ ...p.keys[0], keyId: 'z-same-fingerprint' }); },
    (p) => { p.keys = []; }, (p) => { p.keys = Array(9).fill(p.keys[0]); },
    (p) => { p.keys[0].algorithm = 'rsa'; }, (p) => { p.architectures = ['x64', 'arm64']; },
    (p) => { p.architectures = ['x64', 'x64']; }, (p) => { p.architectures = []; },
    (p) => { p.authorizedPurpose = 'canonical-native'; }, (p) => { p.purpose = P; },
    (p) => { p.artifacts[0].size = 1; }, (p) => { p.platform = 'darwin'; },
  ]) { const p = policy(); edit(p); assert.throws(() => validateServiceStatusNativePolicy(p), invalid); }
  const ordered = policy(); ordered.keys = [{ ...ordered.keys[0], keyId: 'z' }, { keyId: 'a', algorithm: 'p256', publicKeySpki: EC.toString('base64') }];
  assert.throws(() => validateServiceStatusNativePolicy(ordered), invalid);
  ordered.keys.reverse(); assert.equal(validateServiceStatusNativePolicy(ordered).keys.length, 2);
});

test('key ID and signature encodings enforce ASCII/exact bounds without claiming signature validity', () => {
  for (const id of ['a', 'A' + '-'.repeat(127)]) {
    const s = signature(); s.keyId = id; assert.equal(validateServiceStatusNativeSignature(s).keyId, id);
  }
  for (const keyId of ['', '-a', 'a'.repeat(129), 'a\n', 'é', 'a b']) {
    const s = signature(); s.keyId = keyId; assert.throws(() => validateServiceStatusNativeSignature(s), invalid);
    const p = policy(); p.keys[0].keyId = keyId; assert.throws(() => validateServiceStatusNativePolicy(p), invalid);
  }
  for (const [algorithm, lengths] of [['ed25519', [0, 1, 63, 65]], ['p256', [0, 1, 7, 73]]]) {
    for (const n of lengths) assert.throws(() => validateServiceStatusNativeSignature(signature(algorithm, n)), invalid);
  }
  for (const n of [8, 72]) assert.equal(validateServiceStatusNativeSignature(signature('p256', n)).algorithm, 'p256');
  for (const value of ['AA', 'AB==', 'AA==\n', '====', '_'.repeat(88)]) {
    const s = signature(); s.signature = value; assert.throws(() => validateServiceStatusNativeSignature(s), invalid);
  }
});

test('preimage binds exact canonical M and T digests, algorithm and key ID under one NUL domain separator', () => {
  const m = canonicalJsonBytes(manifest()); const t = canonicalJsonBytes(policy()); const s = signature();
  const actual = serviceStatusNativeSignaturePreimage(m, t, s);
  const prefix = Buffer.from('GJC-SERVICE-STATUS-PRIVATE-NATIVE-V1\0');
  assert.ok(actual.subarray(0, prefix.length).equals(prefix));
  assert.deepEqual(actual.subarray(prefix.length), Buffer.from(`{"algorithm":"ed25519","keyId":"rfc-public-parser-only","manifestSha256":"${hash(m)}","policySha256":"${hash(t)}"}`));
  assert.equal([...actual].filter((byte) => byte === 0).length, 1);
  const changed = mutable(manifest()); changed.artifacts[1].sha256 = 'f'.repeat(64);
  assert.notDeepEqual(serviceStatusNativeSignaturePreimage(canonicalJsonBytes(changed), t, s), actual);
  const changedPolicy = policy(); changedPolicy.architectures = ['x64'];
  assert.notDeepEqual(serviceStatusNativeSignaturePreimage(m, canonicalJsonBytes(changedPolicy), s), actual);
  assert.notDeepEqual(serviceStatusNativeSignaturePreimage(m, t, { ...s, keyId: 'other' }), actual);
  assert.notDeepEqual(serviceStatusNativeSignaturePreimage(m, t, signature('p256', 8)), actual);
  assert.throws(() => serviceStatusNativeSignaturePreimage(Buffer.concat([m, Buffer.from('\n')]), t, s), invalid);
});

test('real Node verification refuses deliberately invalid bytes; no successful private-purpose authentication is available', () => {
  const m = canonicalJsonBytes(manifest()); const p = policy(); const t = canonicalJsonBytes(p);
  assert.throws(() => verifyServiceStatusNativeMetadata(m, t, canonicalJsonBytes(signature())), (error) => invalid(error) && error.code === 'PRIVATE_NATIVE_SIGNATURE');
  const s = signature(); s.keyId = 'unknown';
  assert.throws(() => verifyServiceStatusNativeMetadata(m, t, canonicalJsonBytes(s)), (error) => error.code === 'PRIVATE_NATIVE_KEY');
  assert.throws(() => verifyServiceStatusNativeMetadata(m, t, canonicalJsonBytes(signature('p256', 8))), (error) => error.code === 'PRIVATE_NATIVE_KEY');
  p.architectures = ['arm64'];
  assert.throws(() => verifyServiceStatusNativeMetadata(m, canonicalJsonBytes(p), canonicalJsonBytes(signature())), (error) => error.code === 'PRIVATE_NATIVE_TARGET');
  p.architectures = ['x64']; p.keys[0].algorithm = 'p256'; p.keys[0].publicKeySpki = EC.toString('base64');
  assert.throws(() => verifyServiceStatusNativeMetadata(m, canonicalJsonBytes(p), canonicalJsonBytes(signature('p256', 8))), (error) => error.code === 'PRIVATE_NATIVE_SIGNATURE');
});
