import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { setImmediate } from 'node:timers/promises';
import { types } from 'node:util';
import { runInThisContext } from 'node:vm';
import { APPLICATION_BUNDLE_INVENTORY_PATH, DEPLOYMENT_ENVELOPE_LIMITS } from '@gjc-remote/shared/deployment-envelope';
import { canonicalJsonHash, isHex64, utf8Compare } from '@gjc-remote/shared/strict-json';
import {
  buildServiceArtifactBinding,
  LINUX_PACKAGE_PROFILE,
  serviceNativeIdentityFingerprint,
  validateServiceArtifactBinding,
  validateServiceRoles,
} from '@gjc-remote/shared/service-lifecycle-envelope';
import {
  readLinuxPublicationSelection,
  scanLinuxPublicationTree,
  SERVICE_COMPATIBILITY_LIMITS,
} from '../src/service-compatibility.js';
import { inspectLinuxSuccessorPublication } from '../src/service-linux-successor-publication.js';

// No signing keys or product bypass. Only the fixture copy substitutes the
// pinned manifest and SDK graph, keeping both real physical readers intact.
const source = readFileSync(new URL('../src/service-linux-successor-publication.js', import.meta.url), 'utf8');
const fixtureInspector = runInThisContext(`({ performance, setImmediate, types, APPLICATION_BUNDLE_INVENTORY_PATH,
  DEPLOYMENT_ENVELOPE_LIMITS, isHex64, serviceNativeIdentityFingerprint, validateServiceArtifactBinding,
  validateServiceRoles, assertPinnedDeploymentManifest, inspectLinuxCandidate, readLinuxPublicationSelection,
  scanLinuxPublicationTree, SERVICE_COMPATIBILITY_LIMITS }) => {
  ${source.slice(source.indexOf('const aborted =')).replace('export async function', 'async function')}
  return inspectLinuxSuccessorPublication;
}`);
const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const roles = Object.freeze(Object.fromEntries(['management', 'bot', 'recovery', 'daemon', 'system'].map((name, index) =>
  [name, Object.freeze({ kind: 'uid', value: `uid:${name === 'system' ? 0 : 1001 + index}` })])));
const inventory = APPLICATION_BUNDLE_INVENTORY_PATH;
const root = `/opt/gjc-remote/releases/${hash('archive')}`;
const refusal = 'SERVICE_LINUX_SUCCESSOR_PUBLICATION_REFUSED';
const nativeExternalHistoryLimits = Object.freeze({ entries: 100_000, nameBytes: 64 * 1024 * 1024 });

function nativeExternalHistoryCharge(relative, entries) {
  const segments = relative === '' ? [] : relative.split('/');
  let prefix = '';
  const charge = { entries: segments.length + 1, nameBytes: Buffer.byteLength(relative, 'utf8') };
  for (const segment of segments) {
    prefix = prefix === '' ? segment : `${prefix}/${segment}`;
    charge.nameBytes += Buffer.byteLength(prefix, 'utf8');
  }
  if (entries !== null) {
    charge.entries += entries.length;
    for (const entry of entries) {
      const child = relative === '' ? entry.name : `${relative}/${entry.name}`;
      charge.nameBytes += Buffer.byteLength(child, 'utf8');
    }
  }
  return charge;
}

function fixture({ version = 1, fault, count = 2, nested = false, deepCount = 0, scanMs = 0 } = {}) {
  const controller = new AbortController();
  const handles = new Set();
  const batches = new Map();
  const hashed = [];
  const externalHistory = new Map();
  const state = { scans: 0, opens: 0, inspections: 0, now: 0, acls: [], externalRoots: [], parentReads: [],
    selectionParentReads: [], externalModes: [], historyOverflows: 0, selectionActive: false };
  const deepSegments = deepCount === 0 ? [] : Array.from({ length: 16 }, (_, index) =>
    `segment-${String(index).padStart(2, '0')}${'x'.repeat(230)}`);
  const deepDirectory = ['daemon', ...deepSegments].join('/');
  const paths = [inventory, 'package.json', 'daemon/index.js', 'daemon/addon.node',
    ...(nested ? ['daemon/nested/index.js'] : []),
    ...Array.from({ length: deepCount }, (_, index) => `${deepDirectory}/deep-body-${index}`),
    ...Array.from({ length: count }, (_, index) => `daemon/body-${index}`)];
  const files = Object.freeze(paths.map((path) => Object.freeze({ path, size: path.length, sha256: hash(path),
    executablePolicy: path.endsWith('.node') ? 'required' : 'forbidden' })));
  const manifest = { target: { platform: 'linux', architecture: 'x64' }, manifestFingerprint: hash('manifest'),
    archive: { sha256: hash('archive'), byteLength: 900, entryCount: files.length }, entrypoints: { daemon: 'daemon/index.js' },
    inventory: { byteLength: inventory.length, sha256: hash(inventory), treeFingerprint: hash('tree') } };
  const inspection = Object.freeze({ schemaVersion: 1, kind: 'application-archive-inspection', files,
    entryCount: files.length, archiveByteLength: 900, archiveSha256: manifest.archive.sha256,
    manifestFingerprint: manifest.manifestFingerprint, inventoryFingerprint: hash('inventory'),
    treeFingerprint: manifest.inventory.treeFingerprint });
  const candidate = Object.freeze({ manifest, inspection });
  const objects = new Map();
  function add(path, directory) {
    objects.set(path, { kind: directory ? 'directory' : 'file', identity: { kind: 'linux-service-object-v1',
      profile: directory ? 'service-sdk-install-directory' : 'service-sdk-install-file',
      device: '8', inode: String(objects.size + 1), owner: 'uid:0', securitySha256: hash('sdk'),
      mode: directory ? 0o40750 : path.endsWith('.node') ? 0o100550 : 0o100440 } });
  }
  add('', true);
  add('daemon', true);
  if (nested) add('daemon/nested', true);
  let directory = 'daemon';
  for (const segment of deepSegments) {
    directory = `${directory}/${segment}`;
    add(directory, true);
  }
  for (const path of paths) add(path, false);
  const rootIdentity = objects.get('').identity;
  const directoryIdentity = { ...rootIdentity, profile: 'service-release-directory', securitySha256: hash('release') };
  const binding = buildServiceArtifactBinding({ schemaVersion: version, artifactKind: 'application', rootKind: 'releases',
    artifactFingerprint: manifest.archive.sha256, manifestFingerprint: manifest.manifestFingerprint,
    treeFingerprint: manifest.inventory.treeFingerprint, directoryIdentity,
    directoryIdentityFingerprint: serviceNativeIdentityFingerprint(directoryIdentity, 'linux'),
    ...(version === 3 ? { evidenceProfile: LINUX_PACKAGE_PROFILE, layoutSha256: hash('layout'),
      settlementFingerprint: hash('settlement') } : {}) }, 'linux');
  const file = objects.get('daemon/body-1').identity;
  if (fault === 'empty') add('empty', true);
  if (fault === 'extra') add('unexpected', false);
  if (fault === 'missing') objects.delete('daemon/body-0');
  if (fault === 'alias') file.inode = objects.get(inventory).identity.inode;
  if (fault === 'executable') file.mode = 0o100550;
  if (fault === 'owner') file.owner = roles.management.value;
  if (fault === 'writable') objects.get('daemon').identity.mode = 0o40770;
  if (fault === 'root') rootIdentity.inode = '12345';
  const listing = [...objects].filter(([path]) => path !== '').sort(([a], [b]) => utf8Compare(a, b));
  const originalListingFingerprint = canonicalJsonHash(listing.map(([path, { kind, identity }]) =>
    ({ path, kind, identityFingerprint: serviceNativeIdentityFingerprint(identity, 'linux') })),
  { maxNodes: 4 * listing.length + 1, maxBytes: 16 * 1024 * 1024 });
  const native = {
    verify_exact_service_acl(...args) {
      assert.equal(args.length, 3);
      const [path, observedRoles, profile] = args;
      assert.equal(observedRoles, roles);
      const relative = path === root ? '' : path.slice(root.length + 1);
      assert.ok(objects.has(relative));
      assert.equal(profile, objects.get(relative).kind === 'directory' ? 'service-release-directory' :
        relative.endsWith('.node') ? 'service-release-executable' : 'service-release-file');
      state.acls.push(path);
      if (fault === 'root-acl' && path === root) return false;
      if (fault === 'second-acl' && state.scans === 2 && relative === inventory) return false;
      if (fault === 'file-acl' && relative === 'daemon/body-1') return 1;
      if (fault === 'directory-acl' && relative === 'daemon') throw new Error('private ACL error');
      if (fault === 'ambiguous-acl') throw Object.assign(new Error('private ACL error'), { ambiguous: true });
      return true;
    },
    open_service_external_root(...args) {
      assert.equal(args.length, 3);
      const [absolutePath, profile, observedRoles] = args;
      assert.equal(observedRoles, roles);
      assert.equal(absolutePath, root);
      assert.equal(profile, 'sdk-install');
      if (fault === 'ambiguous-open') throw Object.assign(new Error('private open error'), { ambiguous: true });
      const handle = { id: ++state.opens };
      handles.add(handle);
      externalHistory.set(handle, { entries: 0, nameBytes: 0 });
      if (state.scans === 1 && handles.size === 1) state.selectionActive = true;
      state.externalRoots.push(absolutePath);
      const identity = objects.get(absolutePath.slice(root.length + 1)).identity;
      if (fault === 'root-security' && handle.id === 2) identity.securitySha256 = hash('changed');
      return { handle, profile, absolutePath, rootIdentity: { ...identity }, absence: null, writes: fault === 'writes' ? 1 : 0 };
    },
    read_service_external_object(...args) {
      assert.equal(args.length, 4);
      const [handle, path, mode, maximum] = args;
      assert.ok(handles.has(handle));
      assert.ok(Number.isSafeInteger(maximum) && maximum >= 0);
      assert.ok(['facts', 'directory', 'bytes', 'first-line'].includes(mode), `unsupported Linux external mode: ${mode}`);
      state.externalModes.push({ handle: handle.id, mode, path });
      if (fault === 'ambiguous-read') throw Object.assign(new Error('private read error'), { ambiguous: true });
      if (mode === 'directory' && path !== '') state.parentReads.push({ handle: handle.id, path });
      if (path === '') {
        state.scans++;
        if (state.scans !== 1) state.selectionActive = false;
        state.now += fault === 'timeout' ? 900_000 : scanMs;
        if (fault === 'recreated' && state.scans === 2) file.inode = '9876';
        if (fault === 'abort') controller.abort(new Error('private'));
      }
      const { kind, identity } = objects.get(path);
      const entries = kind === 'directory' ? listing.filter(([name]) => {
        const separator = name.lastIndexOf('/');
        return (separator < 0 ? '' : name.slice(0, separator)) === path;
      }).map(([name, row]) =>
        ({ name: name.split('/').at(-1), kind: row.kind, identity: { ...row.identity } })) : null;
      if (mode === 'directory' && path !== '' && state.selectionActive) {
        state.selectionParentReads.push({ handle: handle.id, path });
      }
      const charge = nativeExternalHistoryCharge(path, entries);
      const history = externalHistory.get(handle);
      assert.ok(history);
      if (history.entries + charge.entries > nativeExternalHistoryLimits.entries ||
          history.nameBytes + charge.nameBytes > nativeExternalHistoryLimits.nameBytes) {
        state.historyOverflows++;
        throw new Error('native external history limit exceeded');
      }
      history.entries += charge.entries;
      history.nameBytes += charge.nameBytes;
      const bytes = mode === 'bytes' ? Buffer.from(fault === 'metadata' ? path.toUpperCase() : path) : null;
      if (mode === 'bytes' && fault === 'selection-security') identity.securitySha256 = hash('new');
      return { kind, identity: { ...identity }, entries, bytes, absence: null, writes: 0 };
    },
    read_file_facts_no_follow(absolute, maximum) {
      const path = absolute.slice(root.length + 1);
      assert.equal(absolute, `${root}/${path}`);
      assert.equal(maximum, path.length);
      assert.ok(handles.size > 0);
      const handle = [...handles].reduce((latest, candidate) => candidate.id > latest.id ? candidate : latest);
      batches.set(handle, (batches.get(handle) ?? 0) + 1);
      hashed.push(path);
      if (fault === 'ambiguous-facts') throw Object.assign(new Error('private facts error'), { ambiguous: true });
      const { device, inode, mode, owner } = objects.get(path).identity;
      return { kind: 'linux-file-v1', device, inode: fault === 'raw-identity' ? '777' : inode, mode, owner,
        securitySha256: hash('raw'), size: path.length, sha256: hash(fault === path ? path.toUpperCase() : path) };
    },
    close_service_handle(handle) {
      assert.equal(handles.delete(handle), true);
      externalHistory.delete(handle);
      if (fault === 'close') throw new Error('private');
      if (fault === 'ambiguous' && handle.id === 3) return false;
    },
  };
  const inspect = fixtureInspector({ performance: { now: () => state.now }, setImmediate, types, APPLICATION_BUNDLE_INVENTORY_PATH,
    DEPLOYMENT_ENVELOPE_LIMITS, isHex64, serviceNativeIdentityFingerprint, validateServiceArtifactBinding,
    validateServiceRoles, readLinuxPublicationSelection, scanLinuxPublicationTree, SERVICE_COMPATIBILITY_LIMITS,
    assertPinnedDeploymentManifest(value, purpose) {
      assert.equal(value, manifest);
      assert.equal(purpose, 'application');
    },
    async inspectLinuxCandidate(value, captured) {
      state.inspections++;
      assert.equal(value, candidate);
      assert.deepEqual(captured, new Map([['package.json', Buffer.from('package.json')]]));
      if (fault === 'sdk') throw new Error('private');
    },
  });
  const input = { native, roles, candidate, binding, originalListingFingerprint, signal: controller.signal };
  return { inspect, input, state, handles, rootIdentity, hashed, paths, batches, fault, native, binding, deepDirectory };
}

function selectionParentReads(model) {
  return model.state.selectionParentReads.map(({ path }) => path);
}

function scanFixtureTree(model) {
  const opened = model.native.open_service_external_root(root, 'sdk-install', roles);
  const initial = { handle: opened.handle, identity: opened.rootIdentity,
    identityFingerprint: serviceNativeIdentityFingerprint(opened.rootIdentity, 'linux', 'service-sdk-install-directory') };
  try {
    const reader = { ...model.native, open_service_external_root(path, profile) {
      return model.native.open_service_external_root(path, profile, roles);
    } };
    return scanLinuxPublicationTree(reader, { installationRoot: root, roles }, initial);
  } finally { model.native.close_service_handle(opened.handle); }
}

async function refuses(model, inspect = model.inspect) {
  await assert.rejects(inspect(model.input), (error) => {
    assert.equal(error.code, refusal);
    assert.equal(error.message, refusal);
    assert.equal(error.writes, 0);
    assert.equal(error.ambiguous, ['close', 'ambiguous', 'ambiguous-open', 'ambiguous-read', 'ambiguous-facts',
      'ambiguous-acl'].includes(model.fault));
    assert.equal(error.cause, undefined);
    return true;
  });
  assert.equal(model.handles.size, 0);
}

test('production verifier rejects an unpinned fixture before observing anything', async () => {
  const model = fixture();
  await refuses(model, inspectLinuxSuccessorPublication);
  assert.equal(model.state.opens, 0);
});

function observationFields({ binding, originalListingFingerprint }, baselineListingFingerprint) {
  const { artifactFingerprint, bindingFingerprint, manifestFingerprint, treeFingerprint } = binding;
  return { artifactFingerprint, bindingFingerprint, manifestFingerprint, treeFingerprint,
    originalListingFingerprint, baselineListingFingerprint };
}

for (const version of [1, 3]) {
  test(`v${version} observes all bodies in batches of 80 between independent listings, with no authority`, async () => {
    const model = fixture({ version, count: 80 });
    const result = await model.inspect(model.input);
    assert.deepEqual(result, { ...observationFields(model.input, model.input.originalListingFingerprint),
      listingFingerprint: model.input.originalListingFingerprint,
      rootIdentity: model.rootIdentity, entryCount: model.paths.length + 1, baseline: 'retained', writes: 0 });
    assert.ok(Object.isFrozen(result) && Object.isFrozen(result.rootIdentity));
    assert.deepEqual(model.hashed, model.paths.filter((path) => path !== 'package.json'));
    assert.deepEqual([...model.batches.values()], [1, 78, 4]);
    assert.equal(model.state.scans, 2);
    const paths = [root, `${root}/daemon`, ...model.paths.map(path => `${root}/${path}`)];
    assert.deepEqual(model.state.acls.sort(), [...paths, ...paths].sort());
    assert.equal(model.state.inspections, 1);
    assert.equal(model.handles.size, 0);
    assert.ok(model.state.externalRoots.every((path) => path === root));
    assert.deepEqual(selectionParentReads(model), ['daemon']);
    assert.ok(model.state.externalModes.every(({ mode }) => ['facts', 'directory', 'bytes', 'first-line'].includes(mode)));
  });
}

test('nested publication paths use supported relative directory reads across selection rotation', async () => {
  const model = fixture({ nested: true, count: 80 });
  const result = await model.inspect(model.input);
  assert.equal(result.entryCount, model.paths.length + 2);
  assert.equal(result.writes, 0);
  assert.deepEqual(selectionParentReads(model), ['daemon', 'daemon/nested']);
  assert.deepEqual([...model.batches.values()], [1, 2, 76, 5]);
  assert.notEqual(model.state.selectionParentReads[0].handle, model.state.selectionParentReads[1].handle);
  assert.equal(model.handles.size, 0);
});

test('publication tree rotates after prefix and listed-child charges exhaust native entry history', () => {
  const model = fixture({ count: 25_000 });
  const tree = scanFixtureTree(model);
  assert.equal(tree.entryCount, model.paths.length + 1);
  assert.ok(model.state.opens > 1);
  assert.equal(model.state.historyOverflows, 0);
  assert.equal(model.handles.size, 0);
});

test('directory listing rotates before native child charges exceed the remaining history budget', () => {
  const model = fixture({ count: nativeExternalHistoryLimits.entries - 5 });
  const daemonChildren = model.paths.filter((path) => path.startsWith('daemon/')).length;
  const daemonListingCharge = 2 + daemonChildren;
  const priorRootHistory = 4 + 2 + 2;
  assert.equal(daemonListingCharge, nativeExternalHistoryLimits.entries - 1);
  assert.ok(priorRootHistory + 2 < nativeExternalHistoryLimits.entries);
  assert.ok(priorRootHistory + daemonListingCharge > nativeExternalHistoryLimits.entries);

  const tree = scanFixtureTree(model);
  const rootListing = model.state.externalModes.find(({ mode, path }) => mode === 'directory' && path === '');
  const daemonListing = model.state.externalModes.find(({ mode, path }) => mode === 'directory' && path === 'daemon');
  assert.equal(tree.entryCount, nativeExternalHistoryLimits.entries);
  assert.equal(rootListing.handle, 1);
  assert.notEqual(daemonListing.handle, rootListing.handle);
  assert.equal(model.state.historyOverflows, 0);
  assert.equal(model.handles.size, 0);
});

test('publication tree rotates by cumulative relative prefix name bytes', () => {
  const model = fixture({ deepCount: 1_900 });
  assert.ok(Buffer.byteLength(model.deepDirectory, 'utf8') < 4_096);
  const tree = scanFixtureTree(model);
  assert.equal(tree.entryCount, model.paths.length + 17);
  assert.ok(model.state.opens > 1);
  assert.equal(model.handles.size, 0);
});

for (const fault of ['empty', 'extra', 'missing', 'alias', 'executable', 'owner', 'writable', 'root', 'root-security',
  'metadata', 'selection-security', 'recreated', 'raw-identity', 'daemon/body-1', inventory, 'sdk', 'close',
  'ambiguous', 'ambiguous-open', 'ambiguous-read', 'ambiguous-facts', 'ambiguous-acl', 'abort', 'timeout',
  'writes', 'root-acl',
  'second-acl', 'file-acl', 'directory-acl']) {
  test(`publication refuses ${fault} without leaking handles or diagnostics`, async () => {
    const model = fixture({ fault });
    await refuses(model);
    if (['timeout', 'recreated'].includes(fault)) assert.equal(model.state.scans, 2);
    if (fault === 'sdk') assert.equal(model.state.inspections, 1);
  });
}

test('invalid target, roles, deadline controls, inspection or original digest cannot start a walk', async () => {
  for (const change of [
    (input) => { input.candidate.manifest.target.architecture = 'arm64'; },
    (input) => { input.candidate.manifest.target.platform = 'win32'; },
    (input) => { input.roles = { ...roles, daemon: roles.bot }; },
    (input) => { input.roles = Object.fromEntries(Object.entries(roles)); },
    (input) => { input.binding.bindingFingerprint = hash('other'); },
    (input) => { input.signal = { aborted: false }; },
    (input) => { input.signal = AbortSignal.abort(); },
    (input) => { input.timeoutMs = 5; },
    (input) => { input.candidate = { ...input.candidate }; },
    (input) => { delete input.originalListingFingerprint; },
    (input) => { input.originalListingFingerprint = undefined; },
    (input) => { input.originalListingFingerprint = ''; },
    (input) => { input.originalListingFingerprint = 'abc'; },
    (input) => { input.originalListingFingerprint = hash('x').toUpperCase(); },
    (input) => { input.originalListingFingerprint = `${hash('x')}0`; },
    (input) => { input.originalListingFingerprint = 0; },
    (input) => { input.originalListingFingerprint = false; },
    (input) => { input.originalListingFingerprint = {}; },
    (input) => {
      const { manifest, inspection } = input.candidate;
      const entryCount = SERVICE_COMPATIBILITY_LIMITS.inventoryEntries + 1;
      manifest.archive.entryCount = entryCount;
      input.candidate = Object.freeze({ manifest, inspection: Object.freeze({ ...inspection, entryCount,
        files: Object.freeze(Array(entryCount).fill(inspection.files[0])) }) });
    },
  ]) {
    const model = fixture();
    change(model.input);
    await refuses(model);
    assert.equal(model.state.opens, 0);
  }
});

test('one release may take just under 1800 seconds and is refused at 1800', async () => {
  const inside = fixture({ scanMs: 899_999.5 });
  assert.equal((await inside.inspect(inside.input)).writes, 0);
  assert.equal(inside.state.now, 1_799_999);
  const outside = fixture({ scanMs: 900_000 });
  await refuses(outside);
  assert.equal(outside.state.scans, 2);
});

test('a valid but different original listing stops before content reads', async () => {
  const model = fixture();
  model.input.originalListingFingerprint = hash('other');
  await refuses(model);
  assert.equal(model.state.scans, 1);
  assert.deepEqual(model.hashed, []);
});

test('null takes this call\'s first scan as the baseline and reports first-scan', async () => {
  const model = fixture({ count: 80 });
  const listingFingerprint = model.input.originalListingFingerprint;
  model.input.originalListingFingerprint = null;
  const result = await model.inspect(model.input);
  assert.deepEqual(result, { ...observationFields(model.input, listingFingerprint), listingFingerprint, rootIdentity: model.rootIdentity,
    entryCount: model.paths.length + 1, baseline: 'first-scan', writes: 0 });
  assert.ok(Object.isFrozen(result));
  assert.equal(model.state.scans, 2);
  assert.equal(model.state.inspections, 1);
  assert.deepEqual(model.hashed, model.paths.filter((path) => path !== 'package.json'));
  assert.equal(model.handles.size, 0);
});

test('with null a tree that changes between the two scans is refused after the content comparison', async () => {
  const model = fixture({ fault: 'recreated' });
  model.input.originalListingFingerprint = null;
  await refuses(model);
  assert.equal(model.state.scans, 2);
  assert.equal(model.state.inspections, 1);
});

// Every other check stays in force without a retained fingerprint.
for (const fault of ['empty', 'extra', 'missing', 'alias', 'executable', 'owner', 'writable', 'root', 'root-security',
  'metadata', 'selection-security', 'raw-identity', 'daemon/body-1', inventory, 'sdk', 'close', 'ambiguous', 'abort',
  'timeout', 'writes', 'root-acl', 'second-acl', 'file-acl', 'directory-acl']) {
  test(`publication with a null baseline still refuses ${fault}`, async () => {
    const model = fixture({ fault });
    model.input.originalListingFingerprint = null;
    await refuses(model);
  });
}

test('a null baseline cannot start a walk with invalid roles, binding or signal', async () => {
  for (const change of [
    (input) => { input.roles = { ...roles, daemon: roles.bot }; },
    (input) => { input.binding.bindingFingerprint = hash('other'); },
    (input) => { input.signal = AbortSignal.abort(); },
  ]) {
    const model = fixture();
    model.input.originalListingFingerprint = null;
    change(model.input);
    await refuses(model);
    assert.equal(model.state.opens, 0);
  }
});
