import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  APPLICATION_DEPLOYMENT_REPOSITORY,
  buildApplicationDeploymentManifest,
  buildBundleInventory,
  buildDeploymentCompatibility,
} from '@gjc-remote/shared/deployment-envelope';
import { canonicalJsonBytes, canonicalJsonHash } from '@gjc-remote/shared/strict-json';
import {
  buildServiceArtifactBinding,
  serviceNativeIdentityFingerprint,
  serviceRolesFingerprint,
} from '@gjc-remote/shared/service-lifecycle-envelope';
import { createGenesisEmptyChannels } from '@gjc-remote/shared/mapping-envelope';
import {
  assertLinuxPublicationLocations,
  createLinuxFirstInstallCompatibility,
  createServiceCompatibilityObserverForTest,
  createSdkPackageRootReaderForTest,
  inspectLinuxCandidate,
  linuxCaptureLimit,
  readLinuxPublicationSelection,
  readLinuxServiceCompatibilityRoots,
  readServiceAuthorityScope,
  resolveLinuxSdkStatePaths,
  revalidateLinuxRootIdentities,
  scanLinuxPublicationTree,
  SERVICE_COMPATIBILITY_LIMITS,
  validateLinuxCapturedMetadata,
} from '../src/service-compatibility.js';
import { SDK_EXTERNAL_STATE_REQUIREMENTS } from '../src/service-sdk-contract.js';
import { closeLinuxFirstInstallCandidate, verifyLinuxFirstInstallCandidate } from '../src/service-linux-install-candidate.js';
import { openLinuxFirstInstallArchive } from '../src/service-archive.js';
import { createReadStream } from 'node:fs';
import {
  parseBunProductionLock,
  resolveBunProductionClosure,
  SERVICE_PRODUCTION_WORKSPACES,
} from '../src/service-production-closure.js';

const hash = (value) => createHash('sha256').update(value).digest('hex');
const hex = (character) => character.repeat(64);

const roles = Object.freeze({
  management: Object.freeze({ kind: 'sid', value: 'S-1-5-21-111111111-222222222-333333333-1001' }),
  bot: Object.freeze({ kind: 'sid', value: 'S-1-5-21-111111111-222222222-333333333-1002' }),
  recovery: Object.freeze({ kind: 'sid', value: 'S-1-5-21-111111111-222222222-333333333-1003' }),
  daemon: Object.freeze({ kind: 'sid', value: 'S-1-5-21-111111111-222222222-333333333-1004' }),
  system: Object.freeze({ kind: 'sid', value: 'S-1-5-18' }),
});

function candidateManifest() {
  const inventory = buildBundleInventory({
    payloadEntries: [
      { path: 'bot/src/bot.js', size: 3, sha256: hex('1'), executablePolicy: 'forbidden' },
      { path: 'daemon/src/daemon.js', size: 5, sha256: hex('2'), executablePolicy: 'forbidden' },
      { path: 'native-control/build/Release/native-control.manifest.json', size: 7, sha256: hex('3'), executablePolicy: 'forbidden' },
    ],
  }, { platform: 'win32' });
  const inventoryBytes = canonicalJsonBytes(inventory, {
    maxBytes: 32 * 1024 * 1024,
    maxDepth: 16,
    maxNodes: 600_032,
  });
  const compatibility = buildDeploymentCompatibility({
    bot: {
      domains: [{
        domain: 'bot-mapping-reader',
        readableFormats: ['channels:gjc-management-channels/v2'],
        writableFormats: ['channels:gjc-management-channels/v2'],
      }],
    },
    daemon: {
      domains: [
        { domain: 'daemon-app-session', readableFormats: ['sdk-session:transcript@5'], writableFormats: ['sdk-session:transcript@5'] },
        { domain: 'workspace-lifecycle', readableFormats: ['workspace:workspace-lifecycle-head@1'], writableFormats: ['workspace:workspace-lifecycle-head@1'] },
      ],
      sdkExternalStateContractFingerprint: hex('9'),
    },
  });
  return buildApplicationDeploymentManifest({
    signingKeyId: 'deployment-test',
    releaseId: 'v1.2.3',
    releaseVersion: '1.2.3',
    releaseSequence: 7,
    source: {
      repository: APPLICATION_DEPLOYMENT_REPOSITORY,
      tag: 'v1.2.3',
      commit: '1'.repeat(40),
      tree: '2'.repeat(40),
      bunLockSha256: hex('3'),
    },
    target: { platform: 'win32', architecture: 'x64' },
    archive: {
      name: 'gjc-remote-service-1.2.3-win32-x64.tar.gz',
      mediaType: 'application/gzip',
      byteLength: 4096,
      sha256: hex('4'),
      entryCount: inventory.payloadEntryCount + 1,
    },
    inventory: {
      path: 'bundle-files.json',
      byteLength: inventoryBytes.byteLength,
      sha256: hash(inventoryBytes),
      payloadEntryCount: inventory.payloadEntryCount,
      unpackedPayloadBytes: inventory.unpackedPayloadBytes,
      treeFingerprint: inventory.treeFingerprint,
    },
    entrypoints: { bot: 'bot/src/bot.js', daemon: 'daemon/src/daemon.js' },
    runtimes: { node: { minimumVersion: '26.0.0' }, bun: { minimumVersion: '1.4.0' } },
    nativeControl: {
      manifestPath: 'native-control/build/Release/native-control.manifest.json',
      manifestFingerprint: hex('5'),
      contractVersion: 5,
      contractRevision: 3,
    },
    wireCapabilities: ['gate_presentation_v1', 'terminal_disposition_v1'],
    compatibility,
  });
}

function binding(candidate = candidateManifest()) {
  return {
    candidate,
    component: 'bot',
    serviceKey: 'bot',
    roles,
    workingDirectory: 'C:\\service',
    channelsConfig: 'C:\\service\\channels.json',
    plainHostIds: null,
  };
}

function nativeIdentity(profile, id = '00000000000000000000000000000001', owner = roles.management.value) {
  return {
    profile,
    kind: 'win32-service-object-v1',
    volumeSerial: '0000000000000001',
    fileId: id,
    attributes: 0,
    owner,
    securitySha256: hex('a'),
  };
}

function daemonBinding(candidate = candidateManifest()) {
  return {
    candidate,
    component: 'daemon',
    serviceKey: `daemon-host-${'d'.repeat(64)}`,
    roles,
    workingDirectory: 'C:\\service',
    channelsConfig: null,
    plainHostIds: null,
  };
}

function daemonSdkObserver({
  managementOnly = false,
  mutateCatalog = undefined,
  installationOwner = roles.management.value,
  installationAbsent = false,
  profileIdentity = nativeIdentity('service-daemon-private-directory', '00000000000000000000000000000003', roles.daemon.value),
  attestedProfile = profileIdentity,
  sessionFiles = undefined,
  installationEntryCount = 0,
  installationListing = undefined,
  includeSidecars = false,
  omitSignature = false,
  foreignManifest = false,
} = {}) {
  const binding = daemonBinding();
  const installationRoot = 'C:\\sdk-install';
  const profileRoot = 'C:\\sdk-profile';
  const configIdentity = nativeIdentity('service-daemon-config-directory');
  const catalogIdentity = nativeIdentity('service-daemon-config-file', '00000000000000000000000000000002');
  // The state of the daemon below one work directory: relative path to content, null for a folder.
  const workRoot = 'C:\\work';
  const workIdentity = nativeIdentity('service-daemon-retained-directory', '00000000000000000000000000000008', roles.daemon.value);
  const work = new Map(Object.entries(sessionFiles ?? {}).map(([path, content], index) => [path, { content,
    identity: nativeIdentity(`service-daemon-retained-${content === null ? 'directory' : 'file'}`,
      (0x9000 + index).toString(16).padStart(32, '0'), roles.daemon.value) }]));
  const installationIdentity = nativeIdentity('service-sdk-install-directory',
    '00000000000000000000000000000004', installationOwner);
  const sdkContractFingerprint = hex('9');
  const stateIdentityAttestationFields = {
    schemaVersion: 1,
    profileIdentityFingerprint: serviceNativeIdentityFingerprint(attestedProfile, 'win32'),
    sdkExternalStateContractFingerprint: sdkContractFingerprint,
    guarantee: 'operator-attested-identity',
  };
  const sdk = {
    installationRoot,
    profileRoot: managementOnly ? null : profileRoot,
    packageVersion: SDK_EXTERNAL_STATE_REQUIREMENTS.packageVersion,
    lockIntegrity: SDK_EXTERNAL_STATE_REQUIREMENTS.lockIntegrity,
    sdkExternalStateContractFingerprint: sdkContractFingerprint,
    provenanceManifestPath: 'application.manifest.json',
    provenanceSignaturePath: 'application.manifest.json.sig',
    stateIdentityAttestation: managementOnly ? null : {
      ...stateIdentityAttestationFields,
      attestationFingerprint: canonicalJsonHash(stateIdentityAttestationFields),
    },
  };
  const catalogFields = {
    schemaVersion: 1,
    kind: 'windows-service-state-scope',
    serviceKey: binding.serviceKey,
    rolesFingerprint: serviceRolesFingerprint(roles, 'win32'),
    workDirs: sessionFiles === undefined ? [] : [{ path: workRoot,
      identityFingerprint: serviceNativeIdentityFingerprint(workIdentity, 'win32', 'service-daemon-retained-directory') }],
    nativeWorkspaceRoots: [],
    sdk,
  };
  mutateCatalog?.(catalogFields);
  const scopeFingerprint = canonicalJsonHash(catalogFields);
  const catalog = Buffer.from(JSON.stringify({
    ...catalogFields,
    scopeFingerprint,
  }));
  const directoryEntries = (count, identityOffset) => Array.from({ length: count }, (_, index) => ({
    name: `entry-${String(index).padStart(5, '0')}.js`,
    kind: 'file',
    identity: nativeIdentity('service-sdk-install-file', (identityOffset + index).toString(16).padStart(32, '0')),
  }));
  const sidecarContents = new Map();
  const sidecarEntries = includeSidecars ? [
    {
      name: sdk.provenanceManifestPath,
      kind: 'file',
      identity: nativeIdentity('service-sdk-install-file', '00000000000000000000000000000005'),
      bytes: canonicalJsonBytes(candidateManifest()),
    },
    ...(!omitSignature ? [{
      name: sdk.provenanceSignaturePath,
      kind: 'file',
      identity: nativeIdentity('service-sdk-install-file', '00000000000000000000000000000006'),
      bytes: Buffer.from('{}'),
    }] : []),
  ] : [];
  for (const entry of sidecarEntries) sidecarContents.set(entry.name, entry);
  const installationEntries = installationListing ?? [
    ...directoryEntries(installationEntryCount, 10_000),
    ...sidecarEntries.map(({ name, kind, identity }) => ({ name, kind, identity })),
  ].sort((left, right) => Buffer.compare(Buffer.from(left.name, 'utf8'), Buffer.from(right.name, 'utf8')));
  const installationByName = new Map(installationEntries
    .filter((entry) => entry !== null)
    .map((entry) => [entry.name, entry]));
  let installationChildReads = 0;
  const sidecarByteReads = [];
  const openedRoots = [];
  const closedRoots = [];
  const fileObservation = (identity, bytes) => ({
    kind: 'file', identity, absence: null, bytes, entries: null, writes: 0,
  });
  const directoryObservation = (identity, entries) => ({
    kind: 'directory', identity, absence: null, bytes: null, entries, writes: 0,
  });
  const native = {
    open_service_external_root(absolutePath, profile) {
      openedRoots.push(absolutePath);
      if (installationAbsent && absolutePath === installationRoot) {
        return {
          handle: { absolutePath }, profile, absolutePath, rootIdentity: null,
          absence: {
            parentIdentity: nativeIdentity('service-external-anchor-directory'),
            missingSegments: ['sdk-install'],
          },
          writes: 0,
        };
      }
      const rootIdentity = absolutePath === 'C:\\service' && profile === 'config' ? configIdentity :
        absolutePath === profileRoot && profile === 'sdk-profile' ? profileIdentity :
          absolutePath === workRoot && profile === 'retained-state' ? workIdentity :
            absolutePath === installationRoot && profile === 'sdk-install' ? installationIdentity : null;
      if (rootIdentity === null) throw new Error(`unexpected root ${absolutePath}:${profile}`);
      return { handle: { absolutePath }, profile, absolutePath, rootIdentity, absence: null, writes: 0 };
    },
    read_service_external_object(handle, relativePath, mode) {
      if (handle.absolutePath === 'C:\\service' && relativePath === 'service-authority.json' && mode === 'bytes') {
        return fileObservation(catalogIdentity, catalog);
      }
      if (handle.absolutePath === workRoot && work.has(relativePath)) {
        const { content, identity } = work.get(relativePath);
        if (content !== null) return fileObservation(identity, mode === 'facts' ? null : Buffer.from(content));
        return directoryObservation(identity, [...work].filter(([path]) => path.startsWith(`${relativePath}/`) &&
          !path.slice(relativePath.length + 1).includes('/')).map(([path, entry]) => ({ name: path.slice(relativePath.length + 1),
          kind: entry.content === null ? 'directory' : 'file', identity: entry.identity }))
          .sort((left, right) => Buffer.compare(Buffer.from(left.name), Buffer.from(right.name))));
      }
      if (handle.absolutePath === installationRoot && relativePath === '' && mode === 'directory') {
        return directoryObservation(installationIdentity, installationEntries);
      }
      if (handle.absolutePath === installationRoot) {
        const sidecar = sidecarContents.get(relativePath);
        if (mode === 'bytes' && sidecar) {
          sidecarByteReads.push(relativePath);
          const identity = foreignManifest && relativePath === sdk.provenanceManifestPath
            ? nativeIdentity('service-sdk-install-file', '00000000000000000000000000000007')
            : sidecar.identity;
          return fileObservation(identity, sidecar.bytes);
        }
      }
      if (handle.absolutePath === installationRoot && mode === 'facts') {
        installationChildReads += 1;
        const entry = installationByName.get(relativePath);
        if (entry) return fileObservation(entry.identity, null);
      }
      throw new Error(`unexpected native object ${handle.absolutePath}:${relativePath}:${mode}`);
    },
    read_file_facts_no_follow(absolutePath) {
      const relativePath = absolutePath.slice(installationRoot.length + 1);
      const sidecar = sidecarContents.get(relativePath);
      if (!sidecar) throw new Error(`unexpected SDK facts path ${absolutePath}`);
      return {
        kind: 'win32-file-v1',
        volumeSerial: sidecar.identity.volumeSerial,
        fileId: sidecar.identity.fileId,
        size: sidecar.bytes.byteLength,
        sha256: hash(sidecar.bytes),
        attributes: sidecar.identity.attributes,
        owner: sidecar.identity.owner,
        securitySha256: sidecar.identity.securitySha256,
      };
    },
    close_service_handle(handle) {
      closedRoots.push(handle.absolutePath);
      return { writes: 0 };
    },
  };
  return {
    observer: createServiceCompatibilityObserverForTest({ binding, native }),
    readScope: () => readServiceAuthorityScope(native, {
      component: binding.component, serviceKey: binding.serviceKey,
      roles: binding.roles, workingDirectory: binding.workingDirectory,
    }),
    get installationChildReads() { return installationChildReads; },
    scopeFingerprint,
    openedRoots,
    closedRoots,
    sidecarByteReads,
  };
}

test('SDK package-root callback supplies the exact facts accepted by the production closure resolver', async () => {
  const packageNames = {
    bot: '@gjc-remote/bot',
    daemon: '@gjc-remote/daemon',
    'native-control': '@gjc-remote/native-control',
    shared: '@gjc-remote/shared',
  };
  const sourceWorkspaces = SERVICE_PRODUCTION_WORKSPACES.map((root) => ({
    path: root,
    packageName: packageNames[root],
    packageVersion: '1.0.0',
  }));
  const workspaces = Object.fromEntries([
    ['', { name: 'gjc-remote', version: '1.0.0' }],
    ...sourceWorkspaces.map(({ path, packageName, packageVersion }) => [
      path, { name: packageName, version: packageVersion },
    ]),
  ]);
  const packages = Object.fromEntries(sourceWorkspaces.map(({ path, packageName }) => [
    packageName, [`${packageName}@workspace:${path}`],
  ]));
  const lock = parseBunProductionLock(Buffer.from(JSON.stringify({
    lockfileVersion: 1,
    configVersion: 0,
    workspaces,
    packages,
  })));
  const packageBytes = new Map(sourceWorkspaces.map(({ path, packageName, packageVersion }) => [
    path, Buffer.from(JSON.stringify({ name: packageName, version: packageVersion })),
  ]));
  const readRoots = [];
  const readPackageRoot = createSdkPackageRootReaderForTest({
    packageRoots: new Set(SERVICE_PRODUCTION_WORKSPACES),
    rootEntries: new Map([...packageBytes].map(([root, bytes]) => [root, { size: bytes.byteLength }])),
    treeByPath: new Map(SERVICE_PRODUCTION_WORKSPACES.map((root) => [root, {
      kind: 'directory',
      identityFingerprint: hash(root),
    }])),
    readPackageFile(root, entry) {
      readRoots.push(root);
      const bytes = packageBytes.get(root);
      assert.equal(entry.size, bytes.byteLength);
      return { bytes };
    },
  });

  const closure = await resolveBunProductionClosure({
    lock,
    contract: { sourceWorkspaces },
    platform: 'win32',
    architecture: 'x64',
    packageRoots: new Set(SERVICE_PRODUCTION_WORKSPACES),
    readPackageRoot,
  });

  assert.deepEqual(closure.admittedRoots, new Set(SERVICE_PRODUCTION_WORKSPACES));
  assert.deepEqual(readRoots, SERVICE_PRODUCTION_WORKSPACES);
  assert.equal(closure.nodes.size, SERVICE_PRODUCTION_WORKSPACES.length);
  for (const node of closure.nodes.values()) {
    assert.deepEqual(node.packageBytes, packageBytes.get(node.root));
  }
});

test('bounded listing hashes preserve canonical digests for small existing inventories', () => {
  const listing = [{ path: 'src/daemon.js', kind: 'file', identityFingerprint: hex('a') }];
  assert.equal(
    canonicalJsonHash(listing, {
      maxDepth: 2,
      maxNodes: SERVICE_COMPATIBILITY_LIMITS.inventoryEntries * 4 + 1,
    }),
    canonicalJsonHash(listing),
  );
});

test('the private SDK profile is proved against its attestation and never listed or read', async () => {
  // The native double knows no read below the profile root, so every read would fail differently.
  const fixture = daemonSdkObserver();
  await assert.rejects(() => fixture.observer.assertFirstInstall(), {
    code: 'SERVICE_COMPATIBILITY_SDK_FILE_NOT_IN_INSTALLATION', writes: 0 });
  assert.deepEqual(fixture.openedRoots, ['C:\\service', 'C:\\sdk-profile', 'C:\\sdk-install']);
  assert.deepEqual(fixture.closedRoots, fixture.openedRoots);
  const id = '00000000000000000000000000000003';
  const [name, daemon] = ['service-daemon-private-directory', roles.daemon.value];
  for (const [options, code] of [
    [{ attestedProfile: nativeIdentity(name, '00000000000000000000000000000009', daemon) }, 'SERVICE_COMPATIBILITY_SDK_PROFILE_ATTESTATION'],
    [{ attestedProfile: { ...nativeIdentity(name, id, daemon), securitySha256: hex('b') } }, 'SERVICE_COMPATIBILITY_SDK_PROFILE_ATTESTATION'],
    [{ profileIdentity: nativeIdentity(name, id) }, 'SERVICE_COMPATIBILITY_NATIVE_OWNER'],
    [{ profileIdentity: nativeIdentity('service-sdk-install-directory', id) }, 'SERVICE_COMPATIBILITY_NATIVE_IDENTITY'],
    [{ profileIdentity: nativeIdentity('service-daemon-retained-directory', id, daemon) }, 'SERVICE_COMPATIBILITY_NATIVE_IDENTITY'],
  ]) {
    const refused = daemonSdkObserver(options);
    await assert.rejects(() => refused.observer.assertFirstInstall(), { code, writes: 0 });
    assert.deepEqual(refused.closedRoots, ['C:\\service', 'C:\\sdk-profile']);
  }
});

test('files of the agent in the local folder of a session are no transcripts', async () => {
  const transcript = `${JSON.stringify({ type: 'session', version: SDK_EXTERNAL_STATE_REQUIREMENTS.transcriptVersion })}\n`;
  const root = '.gjc-remote-session';
  const base = { [root]: null, [`${root}/one`]: null, [`${root}/one.jsonl`]: transcript, [`${root}/one/task.jsonl`]: transcript,
    [`${root}/one/local`]: null, [`${root}/one/local/results.jsonl`]: '{"note":1}\n' };
  // The next check after the sessions refuses, so the sessions themselves were accepted.
  const accepted = 'SERVICE_COMPATIBILITY_SDK_FILE_NOT_IN_INSTALLATION';
  const refused = 'SERVICE_COMPATIBILITY_UNSUPPORTED_SESSION_FORMAT';
  for (const [files, code] of [
    [{}, accepted],
    [{ [`${root}/one/local/deep`]: null, [`${root}/one/local/deep/more.jsonl`]: 'text\n' }, accepted],
    [{ [`${root}/one/task.jsonl`]: '{"note":1}\n' }, refused],
    // Only the folder directly below a session counts, and only by its exact name.
    [{ [`${root}/one/local.jsonl`]: '{"note":1}\n' }, refused],
    [{ [`${root}/one/Local`]: null, [`${root}/one/Local/x.jsonl`]: '{"note":1}\n', [`${root}/one/local`]: undefined, [`${root}/one/local/results.jsonl`]: undefined }, refused],
    [{ [`${root}/one/sub`]: null, [`${root}/one/sub/local`]: null, [`${root}/one/sub/local/x.jsonl`]: '{"note":1}\n' }, refused],
    [{ [`${root}/local`]: null, [`${root}/local/x.jsonl`]: '{"note":1}\n' }, refused],
  ]) {
    const sessionFiles = Object.fromEntries(Object.entries({ ...base, ...files }).filter(([, content]) => content !== undefined));
    const fixture = daemonSdkObserver({ sessionFiles });
    await assert.rejects(() => fixture.observer.assertFirstInstall(), { code, writes: 0 }, Object.keys(files).join());
  }
});

test('large SDK installation listings pass the compatibility inventory hashing boundary', async () => {
  // Each mapped entry contains its object plus three values: 3,000 entries
  // exceed strict-json's default 10,000-node limit without nearing inventory caps.
  for (const [label, options, expectedChildReads] of [
    ['installation', { installationEntryCount: 3_000 }, 3_000],
  ]) {
    const fixture = daemonSdkObserver(options);
    await assert.rejects(() => fixture.observer.assertFirstInstall(), {
      code: 'SERVICE_COMPATIBILITY_SDK_FILE_NOT_IN_INSTALLATION',
      writes: 0,
    }, label);
    assert.equal(fixture.installationChildReads, expectedChildReads, label);
  }
});

test('management-only authority projects an explicit null profile without opening an SDK root', () => {
  const fixture = daemonSdkObserver({ managementOnly: true });
  assert.deepEqual(fixture.readScope(), {
    scopeFingerprint: fixture.scopeFingerprint,
    sdkProfileRoot: null,
  });
  assert.deepEqual(fixture.openedRoots, ['C:\\service']);
  assert.deepEqual(fixture.closedRoots, ['C:\\service']);
});

test('management-only scopes still require a complete, owned SDK installation and signed package', async () => {
  for (const [options, code, sidecarReads] of [
    [{}, 'SERVICE_COMPATIBILITY_SDK_FILE_NOT_IN_INSTALLATION', []],
    [{ installationAbsent: true }, 'SERVICE_COMPATIBILITY_ROOT_ABSENT', []],
    [{ installationOwner: roles.daemon.value }, 'SERVICE_COMPATIBILITY_NATIVE_OWNER', []],
    [{ includeSidecars: true }, 'DEPLOYMENT_MANIFEST_INVALID', [
      'application.manifest.json', 'application.manifest.json.sig',
    ]],
    [{ includeSidecars: true, omitSignature: true }, 'SERVICE_COMPATIBILITY_SDK_FILE_NOT_IN_INSTALLATION', [
      'application.manifest.json',
    ]],
    [{ includeSidecars: true, foreignManifest: true }, 'SERVICE_COMPATIBILITY_SDK_FILE_PROFILE_DRIFT', [
      'application.manifest.json',
    ]],
  ]) {
    const fixture = daemonSdkObserver({ managementOnly: true, ...options });
    await assert.rejects(() => fixture.observer.assertFirstInstall(), { code, writes: 0 });
    assert.deepEqual(fixture.openedRoots, ['C:\\service', 'C:\\sdk-install']);
    assert.deepEqual(fixture.closedRoots, fixture.openedRoots);
    assert.deepEqual(fixture.sidecarByteReads, sidecarReads);
  }
});

test('management-only scopes reject incomplete profile declarations and preserve catalog binding', () => {
  for (const [mutateCatalog, code] of [
    [(catalog) => { delete catalog.sdk.profileRoot; }, 'SERVICE_COMPATIBILITY_SDK_SCOPE'],
    [(catalog) => { delete catalog.sdk.stateIdentityAttestation; }, 'SERVICE_COMPATIBILITY_SDK_SCOPE'],
    [(catalog) => { catalog.sdk.profileRoot = 'C:\\sdk-profile'; }, 'SERVICE_COMPATIBILITY_SDK_ATTESTATION'],
    [(catalog) => { catalog.sdk.stateIdentityAttestation = {}; }, 'SERVICE_COMPATIBILITY_SDK_ATTESTATION'],
    [(catalog) => { catalog.sdk = null; }, 'SERVICE_COMPATIBILITY_SDK_SCOPE_MISSING'],
    [(catalog) => { catalog.sdk.installationRoot = null; }, 'SERVICE_COMPATIBILITY_SDK_INSTALLATION_ROOT'],
    [(catalog) => { catalog.sdk.packageVersion = '0.0.0'; }, 'SERVICE_COMPATIBILITY_SDK_SCOPE'],
    [(catalog) => { catalog.sdk.lockIntegrity = 'sha512-untrusted'; }, 'SERVICE_COMPATIBILITY_SDK_SCOPE'],
    [(catalog) => { catalog.rolesFingerprint = hex('0'); }, 'SERVICE_COMPATIBILITY_SCOPE_CATALOG'],
    [(catalog) => { catalog.serviceKey = 'other'; }, 'SERVICE_COMPATIBILITY_SCOPE_CATALOG'],
    [(catalog) => { catalog.workDirs = [{ path: 'C:\\sdk-install', identityFingerprint: hex('b') }]; },
      'SERVICE_COMPATIBILITY_SCOPE_ROOT_OVERLAP'],
    [(catalog) => { catalog.scopeFingerprint = hex('0'); }, 'SERVICE_COMPATIBILITY_SCOPE_FINGERPRINT'],
  ]) {
    const fixture = daemonSdkObserver({ managementOnly: true, mutateCatalog });
    assert.throws(() => fixture.readScope(), { code, writes: 0 });
    assert.deepEqual(fixture.openedRoots, ['C:\\service']);
    assert.deepEqual(fixture.closedRoots, ['C:\\service']);
  }
});

test('profile-bound scopes cannot drop the profile identity attestation', () => {
  const fixture = daemonSdkObserver({
    mutateCatalog: (catalog) => { catalog.sdk.stateIdentityAttestation = null; },
  });
  assert.throws(() => fixture.readScope(), { code: 'SERVICE_COMPATIBILITY_SDK_ATTESTATION', writes: 0 });
  assert.deepEqual(fixture.openedRoots, ['C:\\service']);
});

test('present SDK provenance sidecars are read from the authenticated installation tree before signature validation', async () => {
  const fixture = daemonSdkObserver({ includeSidecars: true });
  await assert.rejects(() => fixture.observer.assertFirstInstall(), {
    code: 'DEPLOYMENT_MANIFEST_INVALID',
    writes: 0,
  });
  assert.deepEqual(fixture.sidecarByteReads, [
    'application.manifest.json',
    'application.manifest.json.sig',
  ]);
});

test('missing or foreign SDK provenance files remain a refusal', async () => {
  const missing = daemonSdkObserver({ includeSidecars: true, omitSignature: true });
  await assert.rejects(() => missing.observer.assertFirstInstall(), {
    code: 'SERVICE_COMPATIBILITY_SDK_FILE_NOT_IN_INSTALLATION',
    writes: 0,
  });
  assert.deepEqual(missing.sidecarByteReads, ['application.manifest.json']);

  const foreign = daemonSdkObserver({ includeSidecars: true, foreignManifest: true });
  await assert.rejects(() => foreign.observer.assertFirstInstall(), {
    code: 'SERVICE_COMPATIBILITY_SDK_FILE_PROFILE_DRIFT',
    writes: 0,
  });
  assert.deepEqual(foreign.sidecarByteReads, ['application.manifest.json']);
});

test('SDK directory inventories above the compatibility limit refuse before hashing entries', async () => {
  const fixture = daemonSdkObserver({ installationListing: Array(100_001).fill(null) });
  await assert.rejects(() => fixture.observer.assertFirstInstall(), {
    code: 'SERVICE_COMPATIBILITY_INVENTORY_INCOMPLETE',
    writes: 0,
  });
  assert.equal(fixture.installationChildReads, 0);
});

test('missing required native root is a refusal, not an empty compatibility receipt', async () => {
  let closeCount = 0;
  let readCount = 0;
  const native = {
    open_service_external_root(absolutePath, profile) {
      return {
        handle: {},
        profile,
        absolutePath,
        rootIdentity: null,
        absence: {
          parentIdentity: nativeIdentity('service-external-anchor-directory'),
          missingSegments: ['service'],
        },
        writes: 0,
      };
    },
    read_service_external_object() {
      readCount += 1;
      throw new Error('unexpected read after absent required root');
    },
    close_service_handle() {
      closeCount += 1;
    },
  };
  const observer = createServiceCompatibilityObserverForTest({ binding: binding(), native });

  await assert.rejects(() => observer.assertFirstInstall(), { code: 'SERVICE_COMPATIBILITY_ROOT_ABSENT', writes: 0 });
  assert.equal(closeCount, 1);
  assert.equal(readCount, 0);
});

test('native read denial remains a refusal and the opened root handle is closed', async () => {
  let closeCount = 0;
  let readCount = 0;
  const native = {
    open_service_external_root(absolutePath, profile) {
      return {
        handle: {},
        profile,
        absolutePath,
        rootIdentity: nativeIdentity('service-bot-config-directory'),
        absence: null,
        writes: 0,
      };
    },
    read_service_external_object() {
      readCount += 1;
      throw Object.assign(new Error('access denied'), { code: 'SERVICE_ACCESS_DENIED', writes: 0 });
    },
    close_service_handle() {
      closeCount += 1;
    },
  };
  const observer = createServiceCompatibilityObserverForTest({ binding: binding(), native });

  await assert.rejects(() => observer.assertFirstInstall(), { code: 'SERVICE_ACCESS_DENIED', writes: 0 });
  assert.equal(closeCount, 1);
  assert.equal(readCount, 1);
});

test('fake native observations cannot mint a first-install evidence receipt', async () => {
  const configIdentity = nativeIdentity('service-bot-config-directory');
  const catalogFields = {
    schemaVersion: 1,
    kind: 'windows-service-state-scope',
    serviceKey: 'bot',
    rolesFingerprint: serviceRolesFingerprint(roles, 'win32'),
    workDirs: [],
    nativeWorkspaceRoots: [],
    sdk: null,
  };
  const catalog = Buffer.from(JSON.stringify({
    ...catalogFields,
    scopeFingerprint: canonicalJsonHash(catalogFields),
  }));
  const channels = Buffer.from(JSON.stringify(createGenesisEmptyChannels({
    tokenConfigGeneration: 1,
    tokenConfigHostSetFingerprint: hex('b'),
    fenceGeneration: 1,
  })));
  let closeCount = 0;
  const native = {
    open_service_external_root(absolutePath, profile) {
      if (absolutePath === 'C:\\service' && profile === 'config') {
        return { handle: { absolutePath }, profile, absolutePath, rootIdentity: configIdentity, absence: null, writes: 0 };
      }
      if (absolutePath === 'C:\\service\\.gjc-remote-control' && profile === 'retained-state') {
        return {
          handle: { absolutePath },
          profile,
          absolutePath,
          rootIdentity: null,
          absence: { parentIdentity: configIdentity, missingSegments: ['.gjc-remote-control'] },
          writes: 0,
        };
      }
      throw new Error('unexpected external root');
    },
    read_service_external_object(handle, relativePath, mode) {
      const absent = (name) => ({
        kind: 'absent',
        identity: null,
        absence: { parentIdentity: configIdentity, missingSegments: [name] },
        bytes: null,
        entries: null,
        writes: 0,
      });
      const file = (id, bytes) => ({
        kind: 'file',
        identity: nativeIdentity('service-bot-config-file', id),
        absence: null,
        bytes,
        entries: null,
        writes: 0,
      });
      if (handle.absolutePath !== 'C:\\service') throw new Error('unexpected native handle');
      if (relativePath === 'service-authority.json' && mode === 'bytes') {
        return file('00000000000000000000000000000002', catalog);
      }
      if (relativePath === 'channels.json' && mode === 'bytes') {
        return file('00000000000000000000000000000003', channels);
      }
      if (mode === 'facts' && [
        '.channels.json.managed-history.json',
        '.channels.json.genesis-bootstrap-blocker',
      ].includes(relativePath)) return absent(relativePath);
      throw new Error(`unexpected native object ${relativePath}:${mode}`);
    },
    close_service_handle() {
      closeCount += 1;
      return { writes: 0 };
    },
  };
  const observer = createServiceCompatibilityObserverForTest({ binding: binding(), native });

  await assert.rejects(() => observer.assertFirstInstall(), { code: 'SERVICE_COMPATIBILITY_RECEIPT_PROVENANCE', writes: 0 });
  assert.equal(closeCount, 4);
  // Update reuses the captured evidence and cannot bypass receipt provenance.
  await assert.rejects(() => observer.assertUpdate({ current: {}, expectedScopeFingerprint: 'a'.repeat(64) }),
    { code: 'SERVICE_COMPATIBILITY_RECEIPT_PROVENANCE', writes: 0 });
  await assert.rejects(() => observer.assertUpdate({ current: {} }), { code: 'SERVICE_COMPATIBILITY_BINDING', writes: 0 });
  assert.equal(closeCount, 4, 'update does not re-open native roots');
});

const PLAIN_CHANNELS = '{"_comment":"text","123":{"hostId":"host-a","workDir":"C:\\\\work"}}';
const [HISTORY, BLOCKER, CONTROL] = ['.channels.json.managed-history.json', '.channels.json.genesis-bootstrap-blocker', '.gjc-remote-control'];

// A bot whose channels.json has this text. A trace is a kind of object, or the code of a native error.
function plainBot({ channels = PLAIN_CHANNELS, plainHostIds = ['host-a'], traces = {} } = {}) {
  const model = { channels, open: 0 };
  const config = nativeIdentity('service-bot-config-directory');
  const scope = { schemaVersion: 1, kind: 'windows-service-state-scope', serviceKey: 'bot',
    rolesFingerprint: serviceRolesFingerprint(roles, 'win32'), workDirs: [], nativeWorkspaceRoots: [], sdk: null };
  const catalog = JSON.stringify({ ...scope, scopeFingerprint: canonicalJsonHash(scope) });
  const absence = (name) => ({ parentIdentity: config, missingSegments: [name] });
  const object = (kind, identity, bytes = null) => ({ kind, identity, absence: null, bytes, entries: kind === 'directory' ? [] : null, writes: 0 });
  const file = (id, text) => object('file', nativeIdentity('service-bot-config-file', id.padStart(32, '0')), text === undefined ? null : Buffer.from(text));
  const trace = (name) => {
    if (/^SERVICE_/.test(traces[name])) throw Object.assign(new Error('refused'), { code: traces[name], writes: 0 });
    return traces[name];
  };
  const native = {
    open_service_external_root(absolutePath, profile) {
      const control = absolutePath === `C:\\service\\${CONTROL}` && profile === 'retained-state';
      assert.ok(control || (absolutePath === 'C:\\service' && profile === 'config'), absolutePath);
      const present = !control || trace(CONTROL) !== undefined;
      model.open += 1;
      return { handle: { control }, profile, absolutePath, writes: 0, absence: present ? null : absence(CONTROL),
        rootIdentity: !present ? null : control ? nativeIdentity('service-bot-retained-directory', '9'.padStart(32, '0'), roles.bot.value) : config };
    },
    read_service_external_object({ control }, name, mode) {
      if (control) return object('directory', nativeIdentity('service-bot-retained-directory', '9'.padStart(32, '0'), roles.bot.value));
      if (name === 'service-authority.json') return file('2', catalog);
      if (name === 'channels.json') return file('3', model.channels);
      assert.ok([HISTORY, BLOCKER].includes(name) && mode === 'facts', name);
      const kind = trace(name);
      return kind === undefined ? { ...object('absent', null), absence: absence(name) } : kind === 'directory' ? object(kind, config) : file('4');
    },
    close_service_handle() { model.open -= 1; return { writes: 0 }; },
  };
  return { model, observer: createServiceCompatibilityObserverForTest({ binding: { ...binding(), plainHostIds }, native }) };
}

// The test observer never gets a receipt, so an accepted scope ends with the last code and can be observed again.
const ACCEPTED = 'SERVICE_COMPATIBILITY_RECEIPT_PROVENANCE';
const refusedPlainBot = async (options, reason, label) => {
  const { model, observer } = plainBot(options);
  await assert.rejects(() => observer.assertFirstInstall(), { code: reason.startsWith('SERVICE_') ? reason : `SERVICE_COMPATIBILITY_${reason}`, writes: 0 }, label);
  assert.equal(model.open, 0, label);
};

test('a plain channel map without managed traces is accepted for install and update', async () => {
  for (const options of [{}, { channels: '{"123":{"hostId":"host-a","workDir":"/srv/work"}}', plainHostIds: ['host-b', 'host-a'] }, { channels: '{}', plainHostIds: [] }]) {
    const { model, observer } = plainBot(options);
    await assert.rejects(() => observer.assertFirstInstall(), { code: ACCEPTED, writes: 0 });
    await assert.rejects(() => observer.assertUpdate({ current: {}, expectedScopeFingerprint: hex('a') }), { code: ACCEPTED, writes: 0 });
    assert.equal(await observer.revalidate(), true);
    model.channels = '{"_comment":"changed"}';
    await assert.rejects(() => observer.revalidate(), { code: 'SERVICE_COMPATIBILITY_SCOPE_DRIFT', writes: 0 });
    assert.equal(model.open, 0);
  }
});

test('a plain channel map is refused after any trace of a managed configuration', async () => {
  for (const name of [HISTORY, BLOCKER, CONTROL]) {
    // Also an empty directory, and an object that does not admit the management account.
    for (const kind of [name === CONTROL ? 'directory' : 'file', 'directory', 'SERVICE_ACCESS_DENIED']) {
      await refusedPlainBot({ traces: { [name]: kind } }, 'MANAGED_TRACES', `${name} ${kind}`);
    }
    await refusedPlainBot({ traces: { [name]: 'SERVICE_STALE' } }, 'SERVICE_STALE', name);
  }
});

test('a managed file keeps the codes of its own checks next to the same objects', async () => {
  const channels = JSON.stringify(createGenesisEmptyChannels({ tokenConfigGeneration: 1, tokenConfigHostSetFingerprint: hex('b'), fenceGeneration: 1 }));
  // The hosts and the environment are rules for a plain map only.
  const { observer } = plainBot({ channels, plainHostIds: null });
  await assert.rejects(() => observer.assertFirstInstall(), { code: ACCEPTED, writes: 0 });
  await refusedPlainBot({ channels, traces: { [BLOCKER]: 'file' } }, 'GENESIS_BLOCKER_PRESENT');
  await refusedPlainBot({ channels, traces: { [BLOCKER]: 'directory' } }, 'GENESIS_BLOCKER_TYPE');
  await refusedPlainBot({ channels, traces: { [HISTORY]: 'directory' } }, 'MANAGED_HISTORY_TYPE');
  for (const name of [HISTORY, BLOCKER, CONTROL]) await refusedPlainBot({ channels, traces: { [name]: 'SERVICE_ACCESS_DENIED' } }, 'SERVICE_ACCESS_DENIED', name);
});

test('a plain channel map has to fit the parser and the hosts of the bot', async () => {
  const route = (fields) => JSON.stringify({ 123: { hostId: 'host-a', workDir: 'C:\\work', ...fields } });
  for (const channels of ['null', '[]', '"text"', '{"version":1}', '{"managementStamp":"x"}', '{"name":{}}', '{"_comment":1}',
    route({ workDir: 'work' }), route({ hostId: ' ' }), route({ extra: true })]) {
    await refusedPlainBot({ channels }, 'UNSUPPORTED_CHANNELS_FORMAT', channels);
  }
  for (const channels of ['{"123":{},"123":{}}', `\ufeff${PLAIN_CHANNELS}`, '{']) await refusedPlainBot({ channels }, 'DECLARED_FILE_JSON', channels);
  for (const plainHostIds of [[], ['host-b'], ['HOST-A']]) await refusedPlainBot({ plainHostIds }, 'CHANNEL_HOST_UNKNOWN', plainHostIds.join());
  await refusedPlainBot({ plainHostIds: null }, 'PLAIN_CHANNELS_ENVIRONMENT');
  for (const plainHostIds of ['host-a', [1]]) assert.throws(() => plainBot({ plainHostIds }), { code: 'SERVICE_COMPATIBILITY_HOST_IDS' });
});

function linuxPathInput(patch = {}) {
  return { workingDirectory: '/srv/work', homeDirectory: '/srv/home', accountHome: '/home/gjc-daemon',
    environment: { HOME: '/srv/home' }, projectEnvironment: { values: {}, dynamic: [] }, xdgDirectories: {}, ...patch };
}

test('Linux SDK paths follow pinned HOME provenance, profile overrides and conditional XDG branches', () => {
  const fixed = resolveLinuxSdkStatePaths(linuxPathInput());
  assert.equal(fixed.configRoot, '/srv/home/.gjc');
  assert.equal(fixed.profileRoot, '/srv/home/.gjc/agent');
  assert.equal(fixed.agentDataRoot, fixed.profileRoot);
  assert.deepEqual(fixed.projectRoots, ['/srv/work/.gjc', '/srv/.gjc', '/.gjc']);
  assert.deepEqual(fixed.workDirs, ['/srv/work']);
  assert.deepEqual(fixed.nativeWorkspaceRoots, []);

  const ambiguous = resolveLinuxSdkStatePaths(linuxPathInput({
    projectEnvironment: { values: { HOME: '/srv/home' }, dynamic: [] } }));
  assert.equal(ambiguous.homeDirectory, '/home/gjc-daemon');
  assert.equal(ambiguous.configRoot, '/home/gjc-daemon/.gjc');
  const distinct = resolveLinuxSdkStatePaths(linuxPathInput({
    projectEnvironment: { values: { HOME: '/other-home' }, dynamic: [] } }));
  assert.equal(distinct.homeDirectory, '/srv/home');
  const dynamic = resolveLinuxSdkStatePaths(linuxPathInput({
    projectEnvironment: { values: { HOME: '$HOME' }, dynamic: ['HOME'] } }));
  assert.equal(dynamic.homeDirectory, '/home/gjc-daemon');

  const redirected = resolveLinuxSdkStatePaths(linuxPathInput({ environment: { HOME: '/srv/home',
    XDG_DATA_HOME: '/srv/data', XDG_STATE_HOME: '/srv/state', XDG_CACHE_HOME: '/srv/cache' },
  xdgDirectories: { '/srv/data/gjc': true, '/srv/state/gjc': false, '/srv/cache/gjc': true } }));
  assert.equal(redirected.dataRoot, '/srv/data/gjc');
  assert.equal(redirected.agentDataRoot, '/srv/data/gjc');
  assert.equal(redirected.stateRoot, '/srv/home/.gjc');
  assert.equal(redirected.agentStateRoot, '/srv/home/.gjc/agent');
  assert.equal(redirected.cacheRoot, '/srv/cache/gjc');

  const custom = resolveLinuxSdkStatePaths(linuxPathInput({ environment: { HOME: '/srv/home',
    GJC_CODING_AGENT_DIR: '../private-profile', XDG_DATA_HOME: '/srv/data' },
  xdgDirectories: { '/srv/data/gjc': true } }));
  assert.equal(custom.profileRoot, '/srv/private-profile');
  assert.equal(custom.dataRoot, '/srv/home/.gjc');
  assert.equal(custom.agentDataRoot, '/srv/private-profile');
  const projectOverride = resolveLinuxSdkStatePaths(linuxPathInput({ environment: { HOME: '/srv/home',
    GJC_CONFIG_DIR: 'untrusted' }, projectEnvironment: { values: { GJC_CONFIG_DIR: 'untrusted' }, dynamic: [] } }));
  assert.equal(projectOverride.configRoot, '/srv/home/.gjc');
});

test('Linux SDK path model refuses unknown target observations and never evaluates accessor inputs', () => {
  assert.throws(() => resolveLinuxSdkStatePaths(linuxPathInput({
    environment: { HOME: '/srv/home', XDG_DATA_HOME: '/srv/data' } })), { code: 'SERVICE_PENDING', writes: 0 });
  assert.throws(() => resolveLinuxSdkStatePaths(linuxPathInput({
    homeDirectory: '/', accountHome: '/', environment: { HOME: '/' } })), { code: 'SERVICE_PENDING', writes: 0 });
  assert.throws(() => resolveLinuxSdkStatePaths(linuxPathInput({ xdgDirectories: { '/unconsumed': true } })),
    { code: 'SERVICE_COMPATIBILITY_LINUX_XDG_OBSERVATIONS', writes: 0 });
  assert.throws(() => resolveLinuxSdkStatePaths(linuxPathInput({ environment: { HOME: '/srv/home',
    NODE_OPTIONS: '--require=untrusted' } })), { code: 'SERVICE_COMPATIBILITY_LINUX_PATH_ENVIRONMENT', writes: 0 });
  let reads = 0;
  const environment = Object.defineProperty({}, 'HOME', { enumerable: true, get() { reads += 1; return '/srv/home'; } });
  assert.throws(() => resolveLinuxSdkStatePaths(linuxPathInput({ environment })),
    { code: 'SERVICE_COMPATIBILITY_LINUX_PATH_ENVIRONMENT', writes: 0 });
  const xdgDirectories = Object.defineProperty({}, '/srv/data/gjc', { enumerable: true,
    get() { reads += 1; return true; } });
  assert.throws(() => resolveLinuxSdkStatePaths(linuxPathInput({ environment: { HOME: '/srv/home', XDG_DATA_HOME: '/srv/data' },
    xdgDirectories })), { code: 'SERVICE_PENDING', writes: 0 });
  assert.equal(reads, 0);
});

test('Linux SDK pure paths match the pinned original resolver in nonprivileged Bun', {
  skip: process.platform !== 'linux' || !process.versions.bun || process.getuid?.() === 0,
}, () => {
  const dirsUrl = new URL('../../node_modules/@gajae-code/utils/src/dirs.ts', import.meta.url);
  assert.equal(hash(readFileSync(dirsUrl)), '199442b56a47bd10540a3582df856c8beae1ba289f8a19ae1ff557a0790b10fa');
  assert.equal(hash(readFileSync(new URL('./env-file.ts', dirsUrl))),
    'f2dc28f746b90f6c7e75a89dc3de0a7b228d04b93af49fcb830c5835b042f4bd');
  const passwd = execFileSync('/usr/bin/getent', ['passwd', String(process.getuid())], {
    env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' }, encoding: 'utf8', maxBuffer: 4096, timeout: 2000 });
  const accountHome = passwd.trimEnd().split(':')[5];
  assert.equal(typeof accountHome, 'string');
  const root = mkdtempSync(join(tmpdir(), 'gjc-compatibility-path-model-'));
  try {
    const homeDirectory = join(root, 'home');
    mkdirSync(homeDirectory);
    for (const category of ['data', 'cache']) mkdirSync(join(root, category, 'gjc'), { recursive: true });
    const script = `import { dirname } from 'node:path';
      const dirs = await import(${JSON.stringify(dirsUrl.href)});
      console.log(JSON.stringify({ homeDirectory: dirs.getTrustedHomeDir(), configRoot: dirs.getConfigRootDir(),
        profileRoot: dirs.getAgentDir(), dataRoot: dirname(dirs.getPluginsDir()), stateRoot: dirname(dirs.getReportsDir()),
        cacheRoot: dirname(dirs.getPuppeteerDir()), agentDataRoot: dirname(dirs.getSessionsDir()),
        agentStateRoot: dirname(dirs.getMemoriesDir()), agentCacheRoot: dirname(dirs.getResidentCacheRootDir(dirs.getAgentDir())) }));`;
    const cases = [
      { environment: {} },
      { environment: {}, project: { HOME: homeDirectory } },
      { environment: { XDG_DATA_HOME: join(root, 'data'), XDG_STATE_HOME: join(root, 'state'), XDG_CACHE_HOME: join(root, 'cache') },
        xdgDirectories: { [join(root, 'data', 'gjc')]: true, [join(root, 'state', 'gjc')]: false,
          [join(root, 'cache', 'gjc')]: true } },
      { environment: { GJC_CODING_AGENT_DIR: join(root, 'custom'), XDG_DATA_HOME: join(root, 'data') },
        xdgDirectories: { [join(root, 'data', 'gjc')]: true } },
      { environment: { GJC_CONFIG_DIR: 'project-selected' }, project: { GJC_CONFIG_DIR: 'project-selected' } },
    ];
    for (const [index, scenario] of cases.entries()) {
      const workingDirectory = join(root, `work-${index}`);
      mkdirSync(workingDirectory);
      if (scenario.project) writeFileSync(join(workingDirectory, '.env'), Object.entries(scenario.project)
        .map(([key, value]) => `${key}=${value}\n`).join(''));
      const environment = { HOME: homeDirectory, ...scenario.environment };
      const expected = resolveLinuxSdkStatePaths({ workingDirectory, homeDirectory, accountHome, environment,
        projectEnvironment: { values: scenario.project ?? {}, dynamic: [] }, xdgDirectories: scenario.xdgDirectories ?? {} });
      const child = spawnSync(process.execPath, ['--eval', script], { cwd: workingDirectory,
        env: { PATH: '/usr/bin:/bin', LC_ALL: 'C', ...environment }, encoding: 'utf8', maxBuffer: 64 * 1024, timeout: 5000 });
      assert.equal(child.status, 0, child.stderr);
      const actual = JSON.parse(child.stdout.trim());
      for (const [key, value] of Object.entries(actual)) assert.equal(value, expected[key], `${index}:${key}`);
    }
  } finally { rmSync(root, { recursive: true, force: true }); }
});

const linuxRoles = Object.freeze(Object.fromEntries(['management', 'bot', 'recovery', 'daemon', 'system']
  .map((role, index) => [role, Object.freeze({ kind: 'uid', value: `uid:${role === 'system' ? 0 : 1001 + index}` })])));

function linuxRootsFixture({ requiredMissing = false, nonemptySdk = false, emptyProfileDirectories = false, closeFailure = false,
  catalogMismatch = false, fileDrift = false, sessionNames = [], homeNames = [] } = {}) {
  const rootPaths = resolveLinuxSdkStatePaths(linuxPathInput());
  const configuration = { runtimePath: '/opt/controller/bin/bun', workingDirectory: '/srv/work',
    homeDirectory: '/srv/home', logDirectory: '/var/log/service' };
  const binding = { serviceKey: `daemon-host-${hex('d')}`, roles: linuxRoles, configuration,
    installationRoot: `/opt/gjc-remote/releases/${hex('a')}` };
  const sdkContract = { sdkExternalStateContractFingerprint: hex('9') };
  const fields = { schemaVersion: 1, kind: 'linux-service-state-scope', serviceKey: binding.serviceKey,
    rolesFingerprint: serviceRolesFingerprint(linuxRoles, 'linux'),
    configurationFingerprint: canonicalJsonHash(configuration), sdk: { installationRoot: binding.installationRoot,
      packageVersion: SDK_EXTERNAL_STATE_REQUIREMENTS.packageVersion, lockIntegrity: SDK_EXTERNAL_STATE_REQUIREMENTS.lockIntegrity,
      sdkExternalStateContractFingerprint: hex('9') }, rootPaths };
  binding.scopeFingerprint = canonicalJsonHash(fields);
  const catalog = Buffer.from(JSON.stringify({ ...fields,
    ...(catalogMismatch ? { rootPaths: { ...rootPaths, workDirs: [] } } : {}), scopeFingerprint: binding.scopeFingerprint }));
  const ids = new Map();
  const identity = (key, profile, owner = linuxRoles.daemon.value, mode = 0o40700) => {
    if (!ids.has(key)) ids.set(key, String(ids.size + 1));
    return { profile, kind: 'linux-service-object-v1', device: '8', inode: ids.get(key), mode, owner, securitySha256: hex('b') };
  };
  const hostIdentity = identity(rootPaths.hostStateRoot, 'service-daemon-retained-directory');
  const hostState = { path: rootPaths.hostStateRoot, device: hostIdentity.device, inode: hostIdentity.inode,
    owner: hostIdentity.owner, mode: hostIdentity.mode, writes: 3, ambiguous: false,
    cleanup: { temporary: 'removed', descriptors: 'closed' } };
  const anchor = identity('anchor', 'service-preserved-container-directory', 'uid:0', 0o40755);
  const catalogRoot = '/etc/gjc-first-install/g003-first-install-v1';
  const required = new Set([rootPaths.homeDirectory, rootPaths.workDirs[0], rootPaths.hostStateRoot]);
  if (nonemptySdk) required.add(rootPaths.configRoot);
  if (emptyProfileDirectories) {
    required.add(rootPaths.configRoot);
    required.add(rootPaths.profileRoot);
  }
  const opened = [], closed = [], reads = [];
  const native = {
    open_service_external_root(absolutePath, profile) {
      opened.push(absolutePath);
      const exists = absolutePath === catalogRoot || required.has(absolutePath);
      const absent = !exists || (requiredMissing && absolutePath === rootPaths.workDirs[0]);
      return { handle: { absolutePath }, absolutePath, profile,
        rootIdentity: absent ? null : identity(absolutePath,
          profile === 'config' ? 'service-daemon-config-directory' : 'service-daemon-retained-directory',
          profile === 'config' ? 'uid:0' : linuxRoles.daemon.value),
        absence: absent ? { parentIdentity: anchor, missingSegments: absolutePath.slice(1).split('/') } : null, writes: 0 };
    },
    read_service_external_object(handle, relative, mode, maximum) {
      reads.push([handle.absolutePath, relative, mode, maximum]);
      if (handle.absolutePath === catalogRoot) {
        assert.equal(relative, 'service-authority.json');
        return { kind: 'file', identity: identity(`${catalogRoot}/${relative}`, 'service-daemon-config-file', 'uid:0', 0o100640),
          absence: null, bytes: catalog, entries: null, writes: 0 };
      }
      const isWork = handle.absolutePath === rootPaths.workDirs[0];
      const names = nonemptySdk && handle.absolutePath === rootPaths.configRoot ? ['config.yml']
        : isWork ? sessionNames : handle.absolutePath === rootPaths.homeDirectory ? homeNames : [];
      const entryIdentity = (name) => identity(`${handle.absolutePath}/${name}`, 'service-daemon-retained-file',
        linuxRoles.daemon.value, 0o100600);
      if (mode === 'directory') {
        const absolutePath = relative === '' ? handle.absolutePath : `${handle.absolutePath}/${relative}`;
        const entries = emptyProfileDirectories && absolutePath === rootPaths.configRoot
          ? [{ name: 'agent', kind: 'directory', identity: identity(rootPaths.profileRoot, 'service-daemon-retained-directory') }]
          : names.map((name) => ({ name, kind: 'file', identity: entryIdentity(name) }));
        return { kind: 'directory', identity: identity(absolutePath, 'service-daemon-retained-directory'),
          absence: null, bytes: null, entries, writes: 0 };
      }
      if (mode === 'facts' && !names.includes(relative)) {
        return { kind: 'absent', identity: null, bytes: null, entries: null, writes: 0,
          absence: { parentIdentity: identity(handle.absolutePath, 'service-daemon-retained-directory'),
            missingSegments: [relative] } };
      }
      const fileIdentity = entryIdentity(relative);
      if (fileDrift) fileIdentity.inode = '999999';
      return { kind: 'file', identity: fileIdentity, absence: null,
        bytes: mode === 'first-line' ? Buffer.from('{"type":"session","version":5}\n') : null, entries: null, writes: 0 };
    },
    close_service_handle(handle) {
      closed.push(handle.absolutePath);
      if (closeFailure) throw new Error('explicit close failed');
    },
  };
  return { native, input: { binding, rootPaths, sdkContract, hostState }, opened, closed, reads };
}

test('Linux roots prove empty and parent-anchored missing paths without granting an evidence brand', () => {
  const fixture = linuxRootsFixture();
  const result = readLinuxServiceCompatibilityRoots(fixture.native, fixture.input);
  assert.equal(result.observations.find((root) => root.rootId === 'daemon-host-state-root').entryCount, 0);
  const profile = result.observations.find((root) => root.rootId === 'daemon-sdk-profile-root');
  assert.equal(profile.rootIdentityFingerprint, null);
  assert.match(profile.absenceFingerprint, /^[a-f0-9]{64}$/);
  assert.equal(profile.listingFingerprint, null);
  assert.equal(Object.hasOwn(result, 'scopeReceipt'), false);
  assert.deepEqual(result.formats, { 'daemon-app-session': [], 'workspace-lifecycle': [] });
  assert.deepEqual(fixture.closed, fixture.opened);
  assert.equal(fixture.opened.includes(fixture.input.binding.installationRoot), false,
    'external retained-root projection cannot inspect a substitute SDK tree');
  const structural = linuxRootsFixture({ emptyProfileDirectories: true });
  const empty = readLinuxServiceCompatibilityRoots(structural.native, structural.input);
  assert.equal(empty.observations.find((root) => root.rootId === 'daemon-sdk-config-root').entryCount, 1);
  assert.equal(empty.observations.find((root) => root.rootId === 'daemon-sdk-profile-root').entryCount, 0);
  assert.deepEqual(structural.closed, structural.opened);
});

test('Linux retained roots preserve case-sensitive names and refuse same-byte physical replacement', () => {
  const distinct = linuxRootsFixture({ sessionNames: ['A.jsonl', 'a.jsonl'] });
  const result = readLinuxServiceCompatibilityRoots(distinct.native, distinct.input);
  assert.deepEqual(result.formats['daemon-app-session'], ['sdk-session:transcript@5']);
  assert.deepEqual(distinct.closed, distinct.opened);
  const drift = linuxRootsFixture({ sessionNames: ['a.jsonl'], fileDrift: true });
  assert.throws(() => readLinuxServiceCompatibilityRoots(drift.native, drift.input),
    { code: 'SERVICE_COMPATIBILITY_ROOT_DRIFT', writes: 0 });
  assert.deepEqual(drift.closed, drift.opened);
});

test('Linux roots refuse unavailable, nonempty unparsed, mismatched and uncertain-close observations', () => {
  for (const [options, expected] of [
    [{ requiredMissing: true }, { code: 'SERVICE_COMPATIBILITY_ROOT_ABSENT', writes: 0 }],
    [{ nonemptySdk: true }, { code: 'SERVICE_PENDING', writes: 0 }],
    [{ catalogMismatch: true }, { code: 'SERVICE_COMPATIBILITY_SCOPE_CATALOG', writes: 0 }],
    [{ closeFailure: true }, { code: 'SERVICE_COMPATIBILITY_NATIVE_CLOSE', writes: 0, ambiguous: true }],
  ]) {
    const fixture = linuxRootsFixture(options);
    assert.throws(() => readLinuxServiceCompatibilityRoots(fixture.native, fixture.input), expected);
    assert.deepEqual(fixture.closed, fixture.opened);
  }
});

function linuxLiveRoots(options) {
  const fixture = linuxRootsFixture(options);
  const { native, input, reads } = fixture;
  const baseline = readLinuxServiceCompatibilityRoots(native, input);
  const { binding, rootPaths, hostState } = input;
  reads.length = 0;
  return { ...fixture, rootPaths,
    revalidate: () => revalidateLinuxRootIdentities(native, binding, rootPaths, input, baseline, hostState) };
}

test('Linux live revalidation repeats only anchored runtime probes in work/home and never traverses host-state', () => {
  const { rootPaths, revalidate, reads, opened, closed } = linuxLiveRoots();
  const expected = [rootPaths.workDirs[0], rootPaths.homeDirectory].flatMap((root) =>
    ['.env', '.env.local', '.env.development', '.env.development.local', 'bunfig.toml', '.bunfig.toml']
      .map((name) => [root, name, 'facts', 0]));
  for (let pass = 0; pass < 2; pass += 1) {
    reads.length = 0;
    const start = opened.length;
    revalidate();
    assert.ok(opened.slice(start).includes(rootPaths.hostStateRoot));
    assert.deepEqual(reads.filter(([, name]) => name !== 'service-authority.json'), expected);
    assert.equal(reads.some(([path]) => path === rootPaths.hostStateRoot), false);
    assert.deepEqual(closed, opened);
  }
});

test('Linux live revalidation refuses competing files created after an earlier clean pass', () => {
  for (const [key, name] of [['sessionNames', '.env.development.local'], ['homeNames', '.bunfig.toml']]) {
    const names = [];
    const { revalidate, opened, closed } = linuxLiveRoots({ [key]: names });
    revalidate();
    names.push(name);
    assert.throws(revalidate, { code: 'SERVICE_COMPATIBILITY_COMPETING_RUNTIME_CONFIG', writes: 0 });
    assert.deepEqual(closed, opened);
  }
});

test('Linux live runtime probes reject uncertain or misbound absence and close failures', () => {
  for (const fault of ['missing', 'replaced', 'name', 'segments', 'read', 'close']) {
    const { native, rootPaths, revalidate, opened, closed } = linuxLiveRoots();
    const read = native.read_service_external_object;
    const close = native.close_service_handle;
    native.read_service_external_object = (handle, name, mode, maximum) => {
      const result = read(handle, name, mode, maximum);
      if (handle.absolutePath === rootPaths.homeDirectory && name === '.env.local') {
        if (fault === 'missing') result.absence.parentIdentity = null;
        if (fault === 'replaced') result.absence.parentIdentity.inode = '999999';
        if (fault === 'name') result.absence.missingSegments = ['.env'];
        if (fault === 'segments') result.absence.missingSegments.push('child');
        if (fault === 'read') throw new Error('uncertain facts');
      }
      return result;
    };
    native.close_service_handle = (handle) => {
      close(handle);
      if (fault === 'close' && handle.absolutePath === rootPaths.homeDirectory) throw new Error('close failed');
    };
    assert.throws(revalidate, fault === 'read' ? /uncertain facts/ : fault === 'close'
      ? { code: 'SERVICE_COMPATIBILITY_NATIVE_CLOSE', writes: 0, ambiguous: true }
      : { code: 'SERVICE_COMPATIBILITY_ANCHORED_ABSENCE', writes: 0 });
    assert.deepEqual(closed, opened);
  }
});

test('Linux extraction capture binds every selected record and rejects excess, missing and late mismatched bytes', () => {
  const signature = 'native-control/build/Release/native-control.manifest.json.sig';
  assert.equal(linuxCaptureLimit(`daemon/node_modules/@gjc-remote/${signature}`), 16 * 1024);
  assert.equal(linuxCaptureLimit('node_modules/@gjc-remote/native-control/build/Release/native_control.node'), null);
  const files = new Map([['bun.lock', Buffer.from('lock')], ['daemon/package.json', Buffer.from('{}')],
    [signature, Buffer.alloc(linuxCaptureLimit(signature), 1)]]);
  const payloadEntries = [...files].map(([path, bytes]) => ({ path, size: bytes.length, sha256: hash(bytes) }));
  const body = { path: 'daemon/src/daemon.js', size: 10, sha256: hex('a') };
  assert.equal(linuxCaptureLimit(body.path), null);
  const inventory = { payloadEntries: [...payloadEntries, body] };
  const observed = validateLinuxCapturedMetadata(inventory, files);
  assert.equal(observed.entryCount, 3);
  assert.equal(observed.markerBytes, 6 + files.get(signature).length);
  const missing = new Map(files);
  missing.delete(signature);
  for (const invalid of [missing, new Map(files).set(body.path, Buffer.alloc(10)),
    new Map(files).set('bun.lock', new Uint8Array(files.get('bun.lock')))]) {
    assert.throws(() => validateLinuxCapturedMetadata(inventory, invalid),
      { code: 'SERVICE_COMPATIBILITY_SDK_METADATA_BINDING', writes: 0 });
  }
  files.get(signature)[0] ^= 1;
  assert.throws(() => validateLinuxCapturedMetadata(inventory, files),
    { code: 'SERVICE_COMPATIBILITY_SDK_FILE_CONTENT_MISMATCH', writes: 0 });
  payloadEntries[2].size += 1;
  assert.throws(() => validateLinuxCapturedMetadata(inventory, files),
    { code: 'SERVICE_COMPATIBILITY_SDK_METADATA_LIMIT', writes: 0 });
});

test('Linux selected publication evidence reopens parents, reads metadata and hashes only critical bodies', () => {
  const binding = { installationRoot: `/opt/gjc-remote/releases/${hex('a')}`, roles: linuxRoles };
  const identity = (inode, directory, executable = false) => ({ kind: 'linux-service-object-v1', device: '8',
    inode: String(inode), owner: 'uid:0', mode: directory ? 0o40750 : executable ? 0o100550 : 0o100440,
    profile: directory ? 'service-sdk-install-directory' : 'service-sdk-install-file', securitySha256: hex('b') });
  const root = identity(1, true);
  const parent = identity(2, true);
  const paths = ['daemon/package.json', 'daemon/index.js', 'daemon/addon.node'];
  const entries = paths.map((path, index) => ({ path, size: path.length, sha256: hash(path),
    executablePolicy: index === 2 ? 'required' : 'forbidden' }));
  const project = (fault) => {
    const open = new Set();
    const bodies = [];
    const native = {
      open_service_external_root(absolutePath, profile) {
        assert.ok([binding.installationRoot, `${binding.installationRoot}/daemon`].includes(absolutePath));
        const handle = { absolutePath };
        open.add(handle);
        return { handle, absolutePath, profile, rootIdentity: absolutePath === binding.installationRoot ? root : parent,
          absence: null, writes: 0 };
      },
      read_service_external_object(handle, path, mode) {
        assert.equal(handle.absolutePath, binding.installationRoot);
        const index = paths.indexOf(path);
        assert.notEqual(index, -1);
        assert.equal(mode, index === 0 ? 'bytes' : 'facts');
        const bytes = index === 0 ? Buffer.from(fault === 'metadata' ? path.toUpperCase() : path) : null;
        return { kind: 'file', identity: identity(fault === 'alias' ? 2 : index + 3, false,
          index === 2 && fault !== 'mode'), bytes, absence: null, entries: null, writes: 0 };
      },
      read_file_facts_no_follow(absolute) {
        const path = absolute.slice(binding.installationRoot.length + 1);
        const index = paths.indexOf(path);
        bodies.push(path);
        const { mode, device, inode, owner } = identity(index + 3, false, index === 2);
        return { kind: 'linux-file-v1', mode, device, inode, owner, securitySha256: hex('c'),
          size: path.length, sha256: fault === path ? hex('0') : hash(path) };
      },
      close_service_handle(handle) {
        assert.equal(open.delete(handle), true);
        if (fault === 'close') throw new Error('close failed');
      },
    };
    try {
      const result = readLinuxPublicationSelection(native, binding, entries, fault === 'root' ? identity(9, true) : root);
      assert.deepEqual(bodies, paths.slice(1));
      assert.equal(result.observation.entryCount, 4);
      assert.equal(result.observation.markerBytes, paths[0].length);
      return result.observation.listingFingerprint;
    } finally { assert.equal(open.size, 0); }
  };
  const baseline = project();
  assert.equal(project(), baseline);
  parent.inode = '20';
  assert.notEqual(project(), baseline);
  parent.inode = '2';
  root.inode = '10';
  assert.notEqual(project(), baseline);
  for (const [fault, suffix] of [['root', 'SDK_PUBLICATION_IDENTITY'], ['alias', 'DIRECTORY_ALIAS'],
    ['mode', 'SDK_FILE_PROFILE_DRIFT'], ['metadata', 'SDK_FILE_CONTENT_MISMATCH'], ['close', 'NATIVE_CLOSE'],
    [paths[1], 'SDK_FILE_INVENTORY_MISMATCH'], [paths[2], 'SDK_FILE_INVENTORY_MISMATCH']]) {
    assert.throws(() => project(fault), { code: `SERVICE_COMPATIBILITY_${suffix}`, writes: 0 });
  }
});

test('Linux SDK scans rotate same-root handles without losing global alias or drift checks', () => {
  const binding = { installationRoot: '/opt/gjc-remote/releases/test', roles: linuxRoles };
  const identity = (inode, directory) => ({ profile: directory ? 'service-sdk-install-directory' : 'service-sdk-install-file',
    kind: 'linux-service-object-v1', device: '8', inode: String(inode), mode: directory ? 0o40750 : 0o100440,
    owner: 'uid:0', securitySha256: hex('b') });
  const root = identity(1, true);
  const initial = { identity: root, identityFingerprint: serviceNativeIdentityFingerprint(root, 'linux') };
  // More entries than can fit a single 100k traversal history even at depth one.
  const entries = new Map();
  let inode = 2;
  const children = (count, directory) => Array.from({ length: count }, (_, index) => ({
    name: String(index).padStart(5, '0'), kind: directory ? 'directory' : 'file', identity: identity(inode++, directory),
  }));
  const directories = children(4, true);
  entries.set('', { identity: root, entries: directories });
  for (const dir of directories) {
    const files = children(8880, false);
    entries.set(dir.name, { identity: dir.identity, entries: files });
    for (const file of files) entries.set(`${dir.name}/${file.name}`, { identity: file.identity });
  }
  const scan = (failure) => {
    const handles = new Set();
    const native = {
      open_service_external_root(absolutePath, profile) {
        const handle = { count: 0 };
        handles.add(handle);
        return { absolutePath, profile, rootIdentity: failure === 'root' ? identity(99, true) : root,
          handle, absence: null, writes: 0 };
      },
      read_service_external_object(handle, path) {
        const item = entries.get(path);
        handle.count += (path ? path.split('/').length : 0) + 1 + (item.entries?.length ?? 0);
        assert.ok(handle.count <= 100_000);
        return { kind: item.entries ? 'directory' : 'file', identity: item.identity, entries: item.entries ?? null,
          absence: null, bytes: null, writes: 0 };
      },
      close_service_handle(handle) {
        assert.equal(handles.delete(handle), true);
        if (failure === 'close') throw new Error('retirement failed');
      },
    };
    try {
      return scanLinuxPublicationTree(native, binding, { ...initial, handle: { count: 0 } });
    } finally { assert.equal(handles.size, 0); }
  };
  assert.equal(scan().entryCount, 35524);
  assert.throws(() => scan('root'), { code: 'SERVICE_COMPATIBILITY_SDK_PUBLICATION_IDENTITY' });
  assert.throws(() => scan('close'), { code: 'SERVICE_COMPATIBILITY_NATIVE_CLOSE' });
  entries.get('00002').entries[0].identity = entries.get('00003').entries[0].identity;
  assert.throws(() => scan(), { code: 'SERVICE_COMPATIBILITY_DIRECTORY_ALIAS' });
});

test('Linux publication locations join every declared file and immediate parent to the independently observed tree', () => {
  const identity = (profile, inode, mode = 0o40750) => ({ profile, kind: 'linux-service-object-v1', device: '8',
    inode, mode, owner: linuxRoles.system.value, securitySha256: hex('b') });
  const rootIdentity = identity('service-sdk-install-directory', '10');
  const rawRoot = { ...rootIdentity, profile: 'service-release-directory', securitySha256: hex('c') };
  const binding = { installationRoot: `/opt/gjc-remote/releases/${hex('a')}` };
  const manifest = { entrypoints: { daemon: 'daemon/src/daemon.js' },
    nativeControl: { manifestPath: 'native-control/build/Release/native-control.manifest.json' } };
  const inventory = buildBundleInventory({ payloadEntries: [
    { path: manifest.entrypoints.daemon, size: 10, sha256: hex('1'), executablePolicy: 'forbidden' },
    { path: manifest.nativeControl.manifestPath, size: 20, sha256: hex('2'), executablePolicy: 'forbidden' },
  ] }, { platform: 'linux' });
  const parents = new Map([
    ['daemon/src', identity('service-sdk-install-directory', '11')],
    ['native-control/build/Release', identity('service-sdk-install-directory', '12')],
  ]);
  const files = inventory.payloadEntries.map((entry, index) => ({ path: entry.path, kind: 'file',
    identity: identity('service-sdk-install-file', String(20 + index), 0o100440) }));
  const tree = { items: [...parents].map(([path, identity]) => ({ path, kind: 'directory', identity })).concat(files) };
  const base = { artifactKind: 'application', rootKind: 'releases',
    artifactFingerprint: hex('a'), manifestFingerprint: hex('d'), treeFingerprint: inventory.treeFingerprint,
    directoryIdentity: rawRoot, directoryIdentityFingerprint: serviceNativeIdentityFingerprint(rawRoot, 'linux') };
  const artifact = buildServiceArtifactBinding({ ...base, schemaVersion: 3, evidenceProfile: 'linux-package-v3',
    layoutSha256: hex('e'), settlementFingerprint: hex('f') }, 'linux');
  const locations = inventory.payloadEntries.map((entry) => ({ binding: artifact, schemaVersion: 1,
    publishedPath: entry.path, absolutePath: `${binding.installationRoot}/${entry.path}`,
    directoryIdentity: { ...parents.get(entry.path.slice(0, entry.path.lastIndexOf('/'))),
      profile: 'service-release-directory', securitySha256: hex('c') },
    fileIdentity: { ...files.find((file) => file.path === entry.path).identity,
      profile: 'service-release-file', securitySha256: hex('c') }, fileSha256: entry.sha256, writes: 0 }));
  const verify = (values) => assertLinuxPublicationLocations({ binding: artifact, locations: values },
    binding, manifest, inventory, tree, rootIdentity);
  assert.doesNotThrow(() => verify(locations), 'ACL evidence domains may differ while physical subjects match');
  const legacy = buildServiceArtifactBinding(base, 'linux');
  const legacyLocations = locations.map((location) => ({ ...location, binding: legacy }));
  assert.throws(() => assertLinuxPublicationLocations({ binding: legacy, locations: legacyLocations },
    binding, manifest, inventory, tree, rootIdentity), { code: 'SERVICE_COMPATIBILITY_SDK_PUBLICATION', writes: 0 });
  for (const change of [{ owner: linuxRoles.management.value }, { mode: 0o100464 }, { mode: 0o100442 }]) {
    tree.items.push({ path: 'other/dependency.js', kind: 'file', identity: { ...files[0].identity, ...change } });
    assert.throws(() => verify(locations), { code: 'SERVICE_COMPATIBILITY_SDK_PUBLICATION_PERMISSIONS', writes: 0 });
    tree.items.pop();
  }
  for (const patch of [
    { fileIdentity: { ...locations[0].fileIdentity, inode: '9999' } },
    { directoryIdentity: { ...locations[0].directoryIdentity, inode: '9998' } },
  ]) assert.throws(() => verify([{ ...locations[0], ...patch }, locations[1]]),
    { code: 'SERVICE_COMPATIBILITY_SDK_PUBLICATION_LOCATION_IDENTITY', writes: 0 });
  for (const patch of [{ absolutePath: '/unrelated/daemon.js' }, { fileSha256: hex('0') }, { writes: 1 }]) {
    assert.throws(() => verify([{ ...locations[0], ...patch }, locations[1]]),
      { code: 'SERVICE_COMPATIBILITY_SDK_PUBLICATION_LOCATION', writes: 0 });
  }
  assert.throws(() => verify([locations[0]]), { code: 'SERVICE_COMPATIBILITY_SDK_PUBLICATION_LOCATION', writes: 0 });
  assert.throws(() => verify([locations[0], locations[0], locations[1]]),
    { code: 'SERVICE_COMPATIBILITY_SDK_PUBLICATION_LOCATION', writes: 0 });
});

test('Linux compatibility factory accepts no receipt, protection flag or success callback authority', () => {
  for (const input of [undefined, {}, { native: {}, immutable: true }, { native: {}, verifyPublished() {} },
    { native: {}, scopeReceipt: {} }]) {
    assert.throws(() => createLinuxFirstInstallCompatibility(input), { code: 'SERVICE_COMPATIBILITY_BINDING', writes: 0 });
  }
  let reads = 0;
  const facade = Object.freeze(Object.defineProperty({}, 'open_service_external_root', { enumerable: true,
    get() { reads += 1; return () => {}; } }));
  assert.throws(() => createLinuxFirstInstallCompatibility({ native: facade }),
    { code: 'SERVICE_COMPATIBILITY_BINDING', writes: 0 });
  assert.equal(reads, 0);
});

test('signed Linux V3 expectations match independent archive metadata and SDK selection', {
  skip: process.platform !== 'linux' || process.arch !== 'x64' || process.getuid?.() === 0 ||
    !process.env.GJC_TEST_SIGNED_LINUX_SOURCE,
}, async (t) => {
  const source = JSON.parse(process.env.GJC_TEST_SIGNED_LINUX_SOURCE);
  const candidate = await verifyLinuxFirstInstallCandidate(source);
  t.after(() => closeLinuxFirstInstallCandidate(candidate));
  const archive = await openLinuxFirstInstallArchive({
    manifest: candidate.manifest, chunks: createReadStream(source.applicationArchivePath),
  });
  t.after(() => archive.close());
  const captured = new Map();
  let count = 0;
  let bytes = 0;
  await archive.consume(async (record, chunks) => {
    const { path, size } = candidate.inspection.files[count++];
    assert.deepEqual(record, { path, size });
    const retain = linuxCaptureLimit(record.path) !== null;
    const parts = [];
    for await (const chunk of chunks) {
      bytes += chunk.byteLength;
      if (retain) parts.push(Buffer.from(chunk));
    }
    if (retain) captured.set(record.path, Buffer.concat(parts));
  });
  assert.equal(count, 33425);
  assert.equal(bytes, 397439586);
  const { entries, metadata } = await inspectLinuxCandidate(candidate, captured);
  assert.equal(metadata.entryCount, captured.size);
  assert.ok(entries.length < count);
  assert.ok(entries.some(({ path }) => path === candidate.manifest.entrypoints.daemon));
  t.diagnostic(`rc.15: ${count} files; ${entries.length} critical files; ${metadata.markerBytes} captured bytes`);
  await assert.rejects(archive.consume(assert.fail));
});

test('real signed Linux candidate under nonroot installer refuses before any native effect', {
  skip: process.platform !== 'linux' || process.arch !== 'x64' || process.getuid?.() === 0 ||
    !process.env.GJC_TEST_SIGNED_LINUX_SOURCE,
}, async (t) => {
  // This optional nonprivileged evidence case uses the actual production-key
  // rc.15 archive, never fixture trust or a manufactured pinned-manifest brand.
  const source = JSON.parse(process.env.GJC_TEST_SIGNED_LINUX_SOURCE);
  const candidate = await verifyLinuxFirstInstallCandidate(source);
  t.after(() => closeLinuxFirstInstallCandidate(candidate));
  let calls = 0;
  const native = Object.freeze(Object.fromEntries(['open_service_external_root', 'read_service_external_object',
    'read_file_facts_no_follow', 'close_service_handle']
    .map((name) => [name, () => { calls += 1; throw new Error(`unexpected ${name}`); }])));
  const observer = createLinuxFirstInstallCompatibility({ native });
  const binding = { generation: hex('1'), roles: linuxRoles, managementGid: 1001, peerUid: 1100,
    peerUrl: 'ws://127.0.0.1:9000', scopeFingerprint: hex('2'), environmentSha256: hex('3'), runtimeSha256: hex('4'),
    target: { component: 'daemon', hostId: 'gjc-first-install-daemon' }, serviceKey: `daemon-host-${hex('5')}`,
    source, configuration: { runtimePath: '/opt/controller/bin/bun', workingDirectory: '/srv/work',
      homeDirectory: '/srv/home', logDirectory: '/var/log/service' } };
  await assert.rejects(() => observer.verifyPublicationProtectionPrerequisite({ candidate, binding }),
    { code: 'SERVICE_PENDING', writes: 0, ambiguous: false });
  assert.equal(calls, 0, 'nonroot invocation cannot create a store, prepare host-state or invoke systemd');
  await assert.rejects(() => observer.verifyPublished({ candidate, request: {}, binding, session: {}, release: {}, publication: {} }),
    { code: 'SERVICE_COMPATIBILITY_OBSERVER_NOT_OBSERVED', writes: 0 });
});
