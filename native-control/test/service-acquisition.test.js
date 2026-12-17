import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test, { after } from 'node:test';
import { gzipSync } from 'node:zlib';
import { Header } from 'tar';
import {
  APPLICATION_BUNDLE_INVENTORY_PATH,
  SHAWL_UPSTREAM,
  buildApplicationDeploymentManifest,
  buildBundleInventory,
  buildDeploymentCompatibility,
  buildShawlDeploymentManifest,
} from '@gjc-remote/shared/deployment-envelope';
import {
  LINUX_PACKAGE_PROFILE,
  buildServiceArtifactBinding,
  buildServiceCandidateProof,
  buildServiceFinalProof,
  buildServiceOldProof,
  buildServicePlatformState,
  buildServiceReferenceRecord,
  buildServiceReferenceSlot,
  buildServiceTransaction,
  buildServiceTransitionProof,
  serviceKeyForTarget,
  serviceNativeIdentityFingerprint,
} from '@gjc-remote/shared/service-lifecycle-envelope';
import {
  canonicalJsonBytes,
  canonicalJsonHash,
  parseCanonicalJsonBytes,
} from '@gjc-remote/shared/strict-json';
import {
  capabilities,
  capabilitySignatures,
  contractRevision,
} from '../src/capabilities.js';
import * as publicApi from '../src/public.js';
import { createPinnedDeploymentInstallation } from '../test-fixtures/pinned-deployment-installation.mjs';

// These tests compose the genuine isolated deployment/native signature verifiers,
// real tar parser, and real offline source with modeled read-only native, session,
// and artifact-access boundaries. They are not evidence for a real service store,
// native artifact root, filesystem ACL/durability, network, TLS, or host mutation.
const installation = await createPinnedDeploymentInstallation({
  keyIds: ['deployment-test'],
  includeAcquisition: true,
  includeStore: true,
});
after(() => installation.dispose());

const BLOCK_BYTES = 512;
const TAR_END = Buffer.alloc(BLOCK_BYTES * 2);
const INVENTORY_LIMITS = Object.freeze({
  maxBytes: 32 * 1024 * 1024,
  maxDepth: 16,
  maxNodes: 600_032,
});
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

function compatibility() {
  return buildDeploymentCompatibility({
    bot: {
      domains: [{
        domain: 'bot-mapping-reader',
        readableFormats: ['mapping-v1'],
        writableFormats: ['mapping-v1'],
      }],
    },
    daemon: {
      domains: [
        {
          domain: 'daemon-app-session',
          readableFormats: ['session-v1'],
          writableFormats: ['session-v1'],
        },
        {
          domain: 'workspace-lifecycle',
          readableFormats: ['workspace-v1'],
          writableFormats: ['workspace-v1'],
        },
      ],
      sdkExternalStateContractFingerprint: '9'.repeat(64),
    },
  });
}

function tarHeader(path, size, executablePolicy) {
  const header = new Header({
    path,
    mode: executablePolicy === 'required' ? 0o755 : 0o644,
    uid: 0,
    gid: 0,
    size,
    mtime: new Date(0),
    type: 'File',
    linkpath: '',
    uname: '',
    gname: '',
    devmaj: 0,
    devmin: 0,
  });
  header.encode();
  return Buffer.from(header.block);
}

function tarEntry(record) {
  const padding = Buffer.alloc((BLOCK_BYTES - (record.bytes.length % BLOCK_BYTES)) % BLOCK_BYTES);
  return Buffer.concat([
    tarHeader(record.path, record.bytes.length, record.executablePolicy),
    record.bytes,
    padding,
  ]);
}

function portableGzip(bytes) {
  const archive = Buffer.from(gzipSync(bytes, { level: 6 }));
  archive[9] = 255;
  return archive;
}

function nativePackageBytes() {
  return canonicalJsonBytes({
    name: '@gjc-remote/native-control',
    version: '2.1.0',
    nativeControlContract: {
      version: 5,
      revision: contractRevision,
      napi: 8,
      platforms: ['linux-x64', 'linux-arm64', 'win32-x64'],
    },
  });
}

function nativeManifestBytes(addonBytes, platform, architecture, claimedAddon = addonBytes) {
  return canonicalJsonBytes({
    contractVersion: 5,
    contractRevision,
    package: '@gjc-remote/native-control',
    version: '2.1.0',
    napi: 8,
    platform,
    arch: architecture,
    addon: 'native_control.node',
    sha256: sha256(claimedAddon),
    capabilities,
    capabilitySignatures,
  });
}

function releasePaths(platform) {
  const root = platform === 'win32' ? 'C:\\modeled-acquisition' : '/modeled-acquisition';
  const join = (name) => platform === 'win32' ? `${root}\\${name}` : `${root}/${name}`;
  return Object.freeze({
    applicationManifestPath: join('application.manifest.json'),
    applicationSignaturePath: join('application.manifest.json.sig'),
    applicationArchivePath: join('application.tar.gz'),
    shawlManifestPath: platform === 'win32' ? join('shawl.manifest.json') : null,
    shawlSignaturePath: platform === 'win32' ? join('shawl.manifest.json.sig') : null,
    shawlExecutablePath: platform === 'win32' ? join('shawl.exe') : null,
  });
}

function buildRelease({
  platform = 'linux',
  architecture = 'x64',
  omit = [],
  invalidArchive = false,
  nativeAddonMismatch = false,
  bundledTrustMismatch = false,
  entrypointExecutablePolicy = 'forbidden',
  addonExecutablePolicy = 'required',
  omitPrimaryAlias = false,
  corruptPrimaryAlias = false,
  corruptNestedAlias = false,
  extraPrimaryAliasFile = false,
  windowsFoldedPrimaryAlias = false,
  aliasMarkerFile = false,
  nodeModulesOnlyShadowAlias = false,
  additionalPayloadEntries = 0,
  extraPayload = [],
  applicationSequence = 7,
  shawlSequence = 3,
} = {}) {
  const releaseVersion = '1.2.3';
  const addonBytes = Buffer.from(`modeled-${platform}-${architecture}-native-addon`);
  const claimedAddon = nativeAddonMismatch
    ? Buffer.from(`different-${platform}-${architecture}-native-addon`)
    : addonBytes;
  const manifestBytes = nativeManifestBytes(
    addonBytes,
    platform,
    architecture,
    claimedAddon,
  );
  const signatureBytes = installation.signNativeManifest(manifestBytes);
  let bundledTrustBytes = Buffer.from(installation.bundledNativeTrustBytes);
  if (bundledTrustMismatch) {
    bundledTrustBytes = Buffer.from(
      bundledTrustBytes.toString('utf8').replace('fixture-native-key', 'different-native-id'),
    );
  }
  const nativeRoot = [
    {
      path: 'native-control/package.json',
      bytes: nativePackageBytes(),
      executablePolicy: 'forbidden',
    },
    {
      path: 'native-control/build/Release/native-control.manifest.json',
      bytes: manifestBytes,
      executablePolicy: 'forbidden',
    },
    {
      path: 'native-control/build/Release/native-control.manifest.json.sig',
      bytes: signatureBytes,
      executablePolicy: 'forbidden',
    },
    {
      path: 'native-control/build/Release/native_control.node',
      bytes: addonBytes,
      executablePolicy: addonExecutablePolicy,
    },
    {
      path: 'native-control/release-keys/trusted.json',
      bytes: bundledTrustBytes,
      executablePolicy: 'forbidden',
    },
  ];
  const primaryPrefix = windowsFoldedPrimaryAlias
    ? 'Node_Modules/@gjc-remote/native-control'
    : 'node_modules/@gjc-remote/native-control';
  const aliasRecord = (prefix, record) => {
    const relative = record.path.slice('native-control/'.length);
    const corrupt =
      ((corruptPrimaryAlias && prefix === primaryPrefix) ||
        (corruptNestedAlias && prefix.startsWith('daemon/'))) &&
      relative === 'package.json';
    return {
      path: `${prefix}/${relative}`,
      bytes: corrupt
        ? Buffer.concat([record.bytes, Buffer.from(' ')])
        : Buffer.from(record.bytes),
      executablePolicy: record.executablePolicy,
    };
  };
  const payload = [
    {
      path: 'bot/src/bot.js',
      bytes: Buffer.from('export const bot = true;\n'),
      executablePolicy: entrypointExecutablePolicy,
    },
    {
      path: 'daemon/src/daemon.js',
      bytes: Buffer.from('export const daemon = true;\n'),
      executablePolicy: entrypointExecutablePolicy,
    },
    ...nativeRoot,
    ...(!omitPrimaryAlias
      ? nativeRoot.map((record) => aliasRecord(primaryPrefix, record))
      : []),
    ...(extraPrimaryAliasFile ? [{
      path: `${primaryPrefix}/extra-runtime-file.js`,
      bytes: Buffer.from('extra primary alias file\n'),
      executablePolicy: 'forbidden',
    }] : []),
    ...nativeRoot.map((record) => aliasRecord(
      'daemon/node_modules/@gjc-remote/native-control',
      record,
    )),
    {
      path: 'native-control/node_modules/modeled-dependency/index.js',
      bytes: Buffer.from('root nested dependency is outside alias equality\n'),
      executablePolicy: 'forbidden',
    },
    {
      path: `${primaryPrefix}/node_modules/modeled-dependency/index.js`,
      bytes: Buffer.from('primary nested dependency may differ\n'),
      executablePolicy: 'forbidden',
    },
    {
      path: 'daemon/node_modules/@gjc-remote/native-control/node_modules/modeled-dependency/index.js',
      bytes: Buffer.from('nested alias dependency may differ\n'),
      executablePolicy: 'forbidden',
    },
    ...(aliasMarkerFile ? [{
      path: 'shadow-marker/node_modules/@gjc-remote/native-control',
      bytes: Buffer.from('alias marker is a regular file\n'),
      executablePolicy: 'forbidden',
    }] : []),
    ...(nodeModulesOnlyShadowAlias ? [{
      path: 'shadow-node-modules/node_modules/@gjc-remote/native-control/node_modules/decoy/index.js',
      bytes: Buffer.from('node_modules-only shadow alias\n'),
      executablePolicy: 'forbidden',
    }] : []),
    ...Array.from({ length: additionalPayloadEntries }, (_, index) => ({
      path: `large-inventory/entry-${String(index).padStart(5, '0')}.bin`,
      bytes: Buffer.alloc(0),
      executablePolicy: 'forbidden',
    })),
    ...extraPayload,
  ].filter((record) => !omit.includes(record.path));
  const inventory = buildBundleInventory({
    payloadEntries: payload.map((record) => ({
      path: record.path,
      size: record.bytes.length,
      sha256: sha256(record.bytes),
      executablePolicy: record.executablePolicy,
    })),
  }, { platform });
  const inventoryBytes = canonicalJsonBytes(inventory, INVENTORY_LIMITS);
  const inventoryRecord = {
    path: APPLICATION_BUNDLE_INVENTORY_PATH,
    bytes: inventoryBytes,
    executablePolicy: 'forbidden',
  };
  const tarBytes = Buffer.concat([
    tarEntry(inventoryRecord),
    ...payload.map(tarEntry),
    TAR_END,
  ]);
  const archiveBytes = invalidArchive
    ? portableGzip(Buffer.from('not a tar archive'))
    : portableGzip(tarBytes);
  const application = buildApplicationDeploymentManifest({
    signingKeyId: 'deployment-test',
    releaseId: `v${releaseVersion}`,
    releaseVersion,
    releaseSequence: applicationSequence,
    source: {
      repository: 'kogangdon/gjc-remote',
      tag: `v${releaseVersion}`,
      commit: 'a'.repeat(40),
      tree: 'b'.repeat(40),
      bunLockSha256: 'c'.repeat(64),
    },
    target: { platform, architecture },
    archive: {
      name: `gjc-remote-service-${releaseVersion}-${platform}-${architecture}.tar.gz`,
      mediaType: 'application/gzip',
      byteLength: archiveBytes.length,
      sha256: sha256(archiveBytes),
      entryCount: inventory.payloadEntryCount + 1,
    },
    inventory: {
      path: APPLICATION_BUNDLE_INVENTORY_PATH,
      byteLength: inventoryBytes.length,
      sha256: sha256(inventoryBytes),
      payloadEntryCount: inventory.payloadEntryCount,
      unpackedPayloadBytes: inventory.unpackedPayloadBytes,
      treeFingerprint: inventory.treeFingerprint,
    },
    entrypoints: {
      bot: 'bot/src/bot.js',
      daemon: 'daemon/src/daemon.js',
    },
    runtimes: {
      node: { minimumVersion: '26.0.0' },
      bun: { minimumVersion: '1.4.0' },
    },
    nativeControl: {
      manifestPath: 'native-control/build/Release/native-control.manifest.json',
      manifestFingerprint: sha256(manifestBytes),
      contractVersion: 5,
      contractRevision,
    },
    wireCapabilities: ['gate_presentation_v1'],
    compatibility: compatibility(),
  });
  const signedApplication = installation.signManifest(application);

  const shawlBytes = platform === 'win32'
    ? Buffer.from('modeled Shawl 1.9.0 executable')
    : null;
  const shawl = platform === 'win32' ? buildShawlDeploymentManifest({
    signingKeyId: 'deployment-test',
    releaseSequence: shawlSequence,
    target: { platform: 'win32', architecture: 'x64' },
    upstream: {
      repository: SHAWL_UPSTREAM.repository,
      tag: SHAWL_UPSTREAM.tag,
      commit: SHAWL_UPSTREAM.commit,
      assetId: 410957225,
      assetName: 'shawl-v1.9.0-win64.zip',
      zipSha256: 'd'.repeat(64),
    },
    executable: {
      name: 'shawl.exe',
      byteLength: shawlBytes.length,
      sha256: sha256(shawlBytes),
      version: SHAWL_UPSTREAM.version,
      versionOutput: `shawl ${SHAWL_UPSTREAM.version}`,
      authenticode: 'unsigned',
    },
    projectAsset: {
      repository: 'kogangdon/gjc-remote',
      tag: `v${releaseVersion}`,
      name: 'gjc-remote-shawl-win32-x64.exe',
    },
  }) : null;
  const signedShawl = shawl === null ? null : installation.signManifest(shawl);
  const paths = releasePaths(platform);
  const files = new Map([
    [paths.applicationManifestPath, signedApplication.manifestBytes],
    [paths.applicationSignaturePath, signedApplication.signatureBytes],
    [paths.applicationArchivePath, archiveBytes],
  ]);
  if (platform === 'win32') {
    files.set(paths.shawlManifestPath, signedShawl.manifestBytes);
    files.set(paths.shawlSignaturePath, signedShawl.signatureBytes);
    files.set(paths.shawlExecutablePath, shawlBytes);
  }
  const source = platform === 'win32' ? {
    kind: 'offline',
    applicationManifestPath: paths.applicationManifestPath,
    applicationSignaturePath: paths.applicationSignaturePath,
    applicationArchivePath: paths.applicationArchivePath,
    shawlManifestPath: paths.shawlManifestPath,
    shawlSignaturePath: paths.shawlSignaturePath,
    shawlExecutablePath: paths.shawlExecutablePath,
  } : {
    kind: 'offline',
    applicationManifestPath: paths.applicationManifestPath,
    applicationSignaturePath: paths.applicationSignaturePath,
    applicationArchivePath: paths.applicationArchivePath,
  };
  return {
    platform,
    architecture,
    application,
    shawl,
    inventory,
    source,
    paths,
    files,
    payload,
    archiveBytes,
    shawlBytes,
  };
}

function modeledFileFacts(path, bytes, platform, ordinal) {
  if (platform === 'linux') {
    return {
      kind: 'linux-file-v1',
      device: '1',
      inode: String(ordinal + 1),
      size: bytes.length,
      sha256: sha256(bytes),
      mode: 0o600,
      owner: 'uid:1000',
      securitySha256: '1'.repeat(64),
    };
  }
  return {
    kind: 'win32-file-v1',
    volumeSerial: '1'.repeat(16),
    fileId: sha256(Buffer.from(`${ordinal}:${path}`)).slice(0, 32),
    size: bytes.length,
    sha256: sha256(bytes),
    attributes: 32,
    owner: 'S-1-5-21-1-2-3-1000',
    securitySha256: '2'.repeat(64),
  };
}

function modeledOfflineNative(release, {
  chunkBytes = 37,
  closeFailurePath = null,
  closeFailures = 0,
  closeFailureCode = 'SERVICE_IO_FAILED',
  closeFailureAmbiguous = false,
  onReadChunk = null,
} = {}) {
  const handles = new Set();
  const opened = [];
  const closed = [];
  const closeAttempts = [];
  let remainingCloseFailures = closeFailures;
  let ordinal = 0;
  const native = {
    open_service_artifact_source(path, maximum, expected) {
      assert.equal(expected, null);
      opened.push(path);
      const bytes = release.files.get(path);
      if (bytes === undefined) return null;
      assert.ok(bytes.length <= maximum);
      const handle = { path, bytes, closed: false };
      handles.add(handle);
      return {
        handle,
        facts: modeledFileFacts(path, bytes, release.platform, ordinal++),
        writes: 0,
      };
    },
    read_service_artifact_chunk(handle, offset, maximum) {
      if (!handles.has(handle) || handle.closed) {
        const error = new Error('MODELED_PRIVATE_CLOSED_HANDLE');
        error.code = 'SERVICE_STALE';
        error.writes = 0;
        throw error;
      }
      assert.ok(maximum <= 1024 * 1024);
      onReadChunk?.(handle, offset);
      const bytes = Buffer.from(handle.bytes.subarray(
        offset,
        Math.min(handle.bytes.length, offset + Math.min(maximum, chunkBytes)),
      ));
      const nextOffset = offset + bytes.length;
      return Object.freeze({
        bytes,
        nextOffset,
        eof: nextOffset === handle.bytes.length,
        writes: 0,
      });
    },
    close_service_handle(handle) {
      closeAttempts.push(handle.path);
      if (handle.path === closeFailurePath && remainingCloseFailures > 0) {
        remainingCloseFailures -= 1;
        const error = new Error('MODELED_PRIVATE_CLOSE_FAILURE');
        error.code = closeFailureCode;
        error.writes = 0;
        error.ambiguous = closeFailureAmbiguous;
        throw error;
      }
      if (!handles.delete(handle)) {
        const error = new Error('MODELED_PRIVATE_DUPLICATE_CLOSE');
        error.code = 'SERVICE_STALE';
        error.writes = 0;
        throw error;
      }
      handle.closed = true;
      closed.push(handle.path);
      return Object.freeze({ writes: 0 });
    },
  };
  return {
    native,
    handles,
    opened,
    closed,
    closeAttempts,
    get remainingCloseFailures() { return remainingCloseFailures; },
  };
}

function sameJson(left, right) {
  return canonicalJsonBytes(left).equals(canonicalJsonBytes(right));
}

function collectChunks(chunks) {
  return (async () => {
    const parts = [];
    let length = 0;
    for await (const value of chunks) {
      const bytes = Buffer.from(value);
      parts.push(bytes);
      length += bytes.length;
    }
    return Buffer.concat(parts, length);
  })();
}

function sessionError(state, code, ambiguous = false) {
  const error = new Error('MODELED_PRIVATE_SESSION_ERROR');
  error.code = code;
  error.writes = state.writes;
  error.ambiguous = ambiguous;
  return error;
}

function deferred() {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
}

function modeledLinuxIdentity(profile, path) {
  return Object.freeze({
    profile,
    kind: 'linux-service-object-v1',
    device: '1',
    inode: BigInt(`0x${sha256(Buffer.from(path)).slice(0, 16)}`).toString(),
    mode: profile === 'service-release-directory' ? 0o40750
      : profile === 'service-release-executable' ? 0o100550 : 0o100440,
    owner: 'uid:0',
    securitySha256: sha256(Buffer.from(`protected:${profile}:${path}`)),
  });
}

function modeledProtectedApplication(release) {
  assert.equal(release.platform, 'linux');
  // This prior bot's committed reference is independent of the new candidate.
  // Native files are reobserved from separate bytes/identities at publication.
  const absoluteRoot = `/opt/gjc-remote/releases/${release.application.archive.sha256}`;
  const directoryIdentity = modeledLinuxIdentity('service-release-directory', absoluteRoot);
  const binding = Object.freeze(buildServiceArtifactBinding({
    artifactKind: 'application', rootKind: 'releases',
    artifactFingerprint: release.application.archive.sha256,
    manifestFingerprint: release.application.manifestFingerprint,
    treeFingerprint: release.application.inventory.treeFingerprint,
    directoryIdentity,
    directoryIdentityFingerprint: serviceNativeIdentityFingerprint(directoryIdentity, 'linux'),
  }, 'linux'));
  const prepared = buildServiceTransaction({
    ...transactionFor(release),
    transactionId: 'committed-bot-publication',
    transactionNonce: '8'.repeat(32),
  });
  const journal = Object.freeze(buildServiceTransaction({
    ...prepared,
    phase: 'committed',
    substep: 'observed',
    previousJournalFingerprint: prepared.transactionFingerprint,
  }));
  const reference = Object.freeze(buildServiceReferenceRecord({
    serviceKey: journal.serviceKey, component: journal.component,
    platform: release.platform, architecture: release.architecture,
    serviceGeneration: journal.serviceGeneration,
    current: Object.freeze(buildServiceReferenceSlot({
      serviceGeneration: journal.serviceGeneration,
      transactionId: journal.transactionId, transactionNonce: journal.transactionNonce,
      artifacts: Object.freeze([binding]),
    }, { platform: release.platform, component: journal.component })),
    previous: null, provisional: null,
  }));
  const files = new Map(release.payload.map((record) => {
    const absolutePath = `${absoluteRoot}/${record.path}`;
    const profile = record.executablePolicy === 'required'
      ? 'service-release-executable' : 'service-release-file';
    return [record.path, {
      bytes: Buffer.from(record.bytes), absolutePath,
      directoryIdentity: modeledLinuxIdentity('service-release-directory', absolutePath.slice(0, absolutePath.lastIndexOf('/'))),
      fileIdentity: modeledLinuxIdentity(profile, absolutePath),
    }];
  }));
  return { binding, journal, reference, files };
}

function observeProtectedApplication(protectedApplication, manifest, component) {
  const { binding, files } = protectedApplication;
  const locations = Object.freeze([
    manifest.entrypoints[component], manifest.nativeControl.manifestPath,
  ].map((relativePath) => {
    const file = files.get(relativePath);
    assert.ok(file, 'modeled existing publication must contain the signed file');
    return Object.freeze({
      binding, schemaVersion: 1, publishedPath: relativePath,
      absolutePath: file.absolutePath,
      directoryIdentity: file.directoryIdentity,
      fileIdentity: file.fileIdentity,
      fileSha256: sha256(file.bytes), writes: 0,
    });
  }));
  return Object.freeze({ binding, locations });
}

function modeledSession(release, prepared, {
  initialWrites = 2,
  captureApplicationInventoryDigest = false,
  cloneRetainResult = false,
  stageGate = null,
  failAccessClose = false,
  accessCloseFailures = 0,
  accessCloseFailureCode = 'SERVICE_IO_FAILED',
  accessCloseFailureAmbiguous = false,
  retainFailure = null,
  failWritePath = null,
  corruptConsume = false,
  onWrite = null,
  failPublish = false,
  mutateIntent = null,
  mutatePublication = null,
  protectedApplication = null,
  mutateApplicationPublication = null,
} = {}) {
  let remainingAccessCloseFailures = accessCloseFailures;
  const plannedLocations = new Map();
  const state = {
    writes: initialWrites,
    journal: prepared,
    log: [],
    retained: new Set(),
    reserved: new Set(),
    borrowed: 0,
    sessionCloseCalls: 0,
    manifestAuthorities: [],
    afterAccessOpened: null,
    applicationInventoryDigest: null,
    applicationPublicationReads: [],
    locationPlanAttempts: [],
  };
  const expectedManifest = (purpose) => purpose === 'application'
    ? release.application
    : release.shawl;
  const candidateFingerprint = (transaction, purpose) => purpose === 'application'
    ? transaction.candidate.applicationManifestFingerprint
    : transaction.candidate.shawlManifestFingerprint;
  const windowsIdentity = (profile, path, attributes) => {
    const facts = modeledFileFacts(path, Buffer.alloc(0), 'win32', 0);
    return Object.freeze({
      profile, kind: 'win32-service-object-v1', attributes,
      volumeSerial: facts.volumeSerial, fileId: facts.fileId,
      owner: facts.owner, securitySha256: facts.securitySha256,
    });
  };
  const readApplicationPublication = (input) => {
    assert.deepEqual(Object.keys(input), ['manifest']);
    const { manifest } = input;
    assert.equal(release.platform, 'linux');
    installation.provenance.assertPinnedDeploymentManifest(manifest, 'application');
    assert.deepEqual(manifest, release.application);
    state.applicationPublicationReads.push(manifest);
    state.manifestAuthorities.push({ step: 'read-publication', purpose: 'application', manifest });
    if (protectedApplication === null || protectedApplication.reference === null) return null;
    const { reference, journal, binding } = protectedApplication;
    const slot = ['current', 'previous'].map((name) => reference[name]).find((candidate) =>
      candidate?.artifacts.some((artifact) => artifact.artifactKind === 'application' &&
        artifact.artifactFingerprint === manifest.archive.sha256));
    if (slot === undefined) return null;
    assert.equal(journal.phase, 'committed');
    assert.equal(reference.serviceKey, journal.serviceKey);
    assert.equal(reference.platform, release.platform);
    assert.equal(reference.architecture, release.architecture);
    assert.equal(slot.transactionId, journal.transactionId);
    assert.equal(slot.transactionNonce, journal.transactionNonce);
    assert.equal(journal.final.applicationManifestFingerprint, manifest.manifestFingerprint);
    assert.deepEqual(slot.artifacts.find((artifact) => artifact.artifactKind === 'application'), binding);
    const publication = observeProtectedApplication(protectedApplication, manifest, prepared.component);
    return mutateApplicationPublication === null ? publication : mutateApplicationPublication(publication);
  };
  const planArtifactLocation = ({ purpose, manifest, relativePath }) => {
    installation.provenance.assertPinnedDeploymentManifest(manifest, purpose);
    assert.deepEqual(manifest, expectedManifest(purpose));
    assert.equal(typeof relativePath, 'string');
    assert.ok(relativePath.length > 0);
    state.locationPlanAttempts.push({ purpose, relativePath });
    if (release.platform === 'linux' && protectedApplication?.files.has(relativePath)) {
      throw sessionError(state, 'SERVICE_PENDING', true);
    }
    if (purpose === 'application') {
      assert.ok([
        manifest.entrypoints[prepared.component],
        manifest.nativeControl.manifestPath,
      ].includes(relativePath));
      assert.ok(release.inventory.payloadEntries.some((record) => record.path === relativePath));
    } else {
      assert.equal(release.platform, 'win32');
      assert.equal(relativePath, manifest.executable.name);
    }
    const rootKind = purpose === 'application' ? 'releases' : 'shawl';
    const artifactFingerprint = purpose === 'application' ? manifest.archive.sha256 : manifest.executable.sha256;
    const absoluteRoot = release.platform === 'linux'
      ? '/opt/gjc-remote/releases'
      : `C:\\gjc-remote\\${rootKind === 'shawl' ? 'supervisors\\shawl' : 'releases'}`;
    const absolutePath = release.platform === 'linux'
      ? `${absoluteRoot}/${artifactFingerprint}/${relativePath}`
      : `${absoluteRoot}\\${artifactFingerprint}\\${relativePath.replaceAll('/', '\\')}`;
    const anchorIdentity = release.platform === 'linux'
      ? modeledLinuxIdentity('service-release-directory', absoluteRoot)
      : windowsIdentity('service-release-directory', absoluteRoot, 16);
    const fields = {
      schemaVersion: 1, rootKind, artifactFingerprint, relativePath, absoluteRoot, absolutePath,
      anchorIdentityFingerprint: serviceNativeIdentityFingerprint(anchorIdentity, release.platform),
      missingSegments: Object.freeze([artifactFingerprint, ...relativePath.split('/')]),
      existingDirectoryIdentity: null, writes: 0,
    };
    const intent = Object.freeze({ ...fields, intentFingerprint: canonicalJsonHash(fields) });
    if (!plannedLocations.has(purpose)) plannedLocations.set(purpose, new Map());
    plannedLocations.get(purpose).set(relativePath, intent);
    state.log.push(`plan:${purpose}:${relativePath}`);
    return mutateIntent === null ? intent : mutateIntent(intent, manifest);
  };
  const assertTransaction = (transaction, phase) => {
    if (!sameJson(transaction, state.journal) || transaction.phase !== phase) {
      throw sessionError(state, 'SERVICE_PENDING');
    }
  };
  const retainDeploymentEnvelope = (input) => {
    if (retainFailure !== null) throw retainFailure;
    assertTransaction(input.transaction, 'prepared');
    const expected = expectedManifest(input.purpose);
    if (candidateFingerprint(input.transaction, input.purpose) !== expected.manifestFingerprint) {
      throw sessionError(state, 'SERVICE_SCOPE_MISMATCH');
    }
    const verified = installation.provenance.verifyPinnedDeploymentProvenance({
      purpose: input.purpose,
      manifestBytes: input.manifestBytes,
      signatureBytes: input.signatureBytes,
      platform: release.platform,
      architecture: release.architecture,
    });
    state.log.push(`retain:${input.purpose}`);
    state.retained.add(input.purpose);
    state.writes += 1;
    if (!cloneRetainResult) return verified;
    return Object.freeze({
      ...verified,
      manifest: structuredClone(verified.manifest),
    });
  };
  const reservePurpose = (purpose, input) => {
    assertTransaction(input.transaction, 'prepared');
    installation.provenance.assertPinnedDeploymentManifest(input.manifest, purpose);
    if (!state.retained.has(purpose) ||
        !sameJson(input.manifest, expectedManifest(purpose))) {
      throw sessionError(state, 'SERVICE_SCOPE_MISMATCH');
    }
    state.log.push(`reserve:${purpose}`);
    state.manifestAuthorities.push({ step: 'reserve', purpose, manifest: input.manifest });
    state.reserved.add(purpose);
    state.writes += 1;
    return Object.freeze({
      purpose,
      sequence: input.manifest.releaseSequence,
      currentSequence: input.currentSequence,
      modeledFloor: true,
    });
  };

  function makeAccess(purpose, manifest, transaction) {
    let closed = false;
    let staged = null;
    let expected = null;
    const written = new Map();
    const expectedAsset = purpose === 'application'
      ? manifest.archive
      : manifest.executable;
    const ensureOpen = () => {
      if (closed) throw sessionError(state, 'SERVICE_STALE');
    };
    const access = {
      async stageAsset(chunks) {
        ensureOpen();
        state.log.push(`stage:${purpose}:start`);
        if (stageGate !== null) {
          stageGate.entered.resolve();
          await stageGate.release.promise;
          ensureOpen();
        }
        const bytes = await collectChunks(chunks);
        ensureOpen();
        if (bytes.length !== expectedAsset.byteLength || sha256(bytes) !== expectedAsset.sha256) {
          throw sessionError(state, 'SERVICE_MANUAL_CLEANUP', true);
        }
        staged = bytes;
        state.writes += 1;
        state.log.push(`stage:${purpose}:done`);
        return Object.freeze({ facts: Object.freeze({ size: bytes.length, sha256: sha256(bytes) }) });
      },
      openStagedAsset() {
        ensureOpen();
        if (staged === null) throw sessionError(state, 'SERVICE_PENDING');
        if (expected !== null && corruptConsume) staged[staged.length - 1] ^= 1;
        state.log.push(`reader:${purpose}:open`);
        let readerClosed = false;
        let claimed = false;
        const chunks = Object.freeze({
          [Symbol.asyncIterator]() {
            if (readerClosed || claimed) throw sessionError(state, 'SERVICE_STALE');
            claimed = true;
            let offset = 0;
            return Object.freeze({
              async next() {
                if (readerClosed) throw sessionError(state, 'SERVICE_STALE');
                if (offset === staged.length) return { done: true, value: undefined };
                const bytes = staged.subarray(offset, Math.min(staged.length, offset + 41));
                offset += bytes.length;
                return { done: false, value: bytes };
              },
              async return() {
                readerClosed = true;
                return { done: true, value: undefined };
              },
              [Symbol.asyncIterator]() { return this; },
            });
          },
        });
        return Object.freeze({
          facts: Object.freeze({ size: staged.length, sha256: sha256(staged) }),
          chunks,
          close() {
            if (readerClosed) return;
            readerClosed = true;
            state.log.push(`reader:${purpose}:close`);
          },
        });
      },
      prepareCandidate(inventoryBytes) {
        ensureOpen();
        state.log.push(`prepare:${purpose}`);
        if (purpose === 'application') {
          const inventory = parseCanonicalJsonBytes(inventoryBytes, INVENTORY_LIMITS);
          if (captureApplicationInventoryDigest) {
            state.applicationInventoryDigest = canonicalJsonHash(inventory, INVENTORY_LIMITS);
          }
          expected = new Map([[APPLICATION_BUNDLE_INVENTORY_PATH, {
            size: manifest.inventory.byteLength,
            sha256: manifest.inventory.sha256,
          }]]);
          for (const record of inventory.payloadEntries) expected.set(record.path, record);
        } else {
          assert.equal(inventoryBytes, null);
          expected = new Map([['shawl.exe', {
            size: manifest.executable.byteLength,
            sha256: manifest.executable.sha256,
          }]]);
        }
        state.writes += 1;
      },
      async writeCandidateFile(path, chunks) {
        ensureOpen();
        const record = expected?.get(path);
        if (!record) throw sessionError(state, 'SERVICE_SCOPE_MISMATCH');
        if (path === failWritePath) {
          state.writes += 1;
          throw sessionError(state, 'SERVICE_MANUAL_CLEANUP', true);
        }
        const bytes = await collectChunks(chunks);
        ensureOpen();
        if (bytes.length !== record.size || sha256(bytes) !== record.sha256) {
          throw sessionError(state, 'SERVICE_MANUAL_CLEANUP', true);
        }
        written.set(path, bytes);
        state.log.push(`write:${purpose}:${path}`);
        state.writes += 1;
        onWrite?.(state, path);
        return Object.freeze({ path, size: bytes.length, sha256: sha256(bytes) });
      },
      publishCandidate() {
        ensureOpen();
        assert.equal(arguments.length, 0);
        if (failPublish) {
          state.writes += 1;
          throw sessionError(state, 'SERVICE_MANUAL_CLEANUP', true);
        }
        if (expected === null || written.size !== expected.size ||
            [...expected.keys()].some((path) => !written.has(path))) {
          throw sessionError(state, 'SERVICE_PENDING');
        }
        if (release.platform === 'linux' && protectedApplication !== null) {
          const publication = observeProtectedApplication(protectedApplication, manifest, prepared.component);
          state.log.push(`publish:${purpose}`);
          return mutatePublication === null ? publication : mutatePublication(publication);
        }
        const intents = [...(plannedLocations.get(purpose)?.values() ?? [])];
        assert.ok(intents.length > 0, 'publication requires prior signed path intents');
        const directoryIdentity = release.platform === 'linux'
          ? modeledLinuxIdentity('service-release-directory', `${intents[0].absoluteRoot}/${intents[0].artifactFingerprint}`)
          : windowsIdentity('service-release-directory', `${intents[0].absoluteRoot}\\${intents[0].artifactFingerprint}`, 16);
        const binding = Object.freeze(buildServiceArtifactBinding({
          artifactKind: purpose, rootKind: intents[0].rootKind,
          artifactFingerprint: intents[0].artifactFingerprint,
          manifestFingerprint: manifest.manifestFingerprint,
          treeFingerprint: purpose === 'application' ? manifest.inventory.treeFingerprint : null,
          directoryIdentity,
          directoryIdentityFingerprint: serviceNativeIdentityFingerprint(directoryIdentity, release.platform),
        }, release.platform));
        const locations = Object.freeze(intents.map((intent) => {
          const record = expected.get(intent.relativePath);
          assert.ok(record);
          const profile = record.executablePolicy === 'required'
            ? 'service-release-executable'
            : 'service-release-file';
          return Object.freeze({
            binding, schemaVersion: 1, publishedPath: intent.relativePath,
            absolutePath: intent.absolutePath,
            directoryIdentity: release.platform === 'linux'
              ? modeledLinuxIdentity('service-release-directory', intent.absolutePath.slice(0, intent.absolutePath.lastIndexOf('/')))
              : directoryIdentity,
            fileIdentity: release.platform === 'linux'
              ? modeledLinuxIdentity(profile, intent.absolutePath)
              : windowsIdentity('service-release-file', intent.absolutePath, 32),
            fileSha256: sha256(written.get(intent.relativePath)), writes: 0,
          });
        }));
        const publication = Object.freeze({ binding, locations });
        state.log.push(`publish:${purpose}`);
        state.writes += 1;
        return mutatePublication === null ? publication : mutatePublication(publication);
      },
      close() {
        if (closed) return;
        state.log.push(`access:${purpose}:close`);
        if (failAccessClose) throw sessionError(state, 'SERVICE_MANUAL_CLEANUP', true);
        if (remainingAccessCloseFailures > 0) {
          remainingAccessCloseFailures -= 1;
          throw sessionError(
            state,
            accessCloseFailureCode,
            accessCloseFailureAmbiguous,
          );
        }
        closed = true;
        state.borrowed -= 1;
      },
    };
    return Object.freeze(access);
  }

  const openArtifactAccess = (input) => {
    state.log.push(`access:${input.purpose}:attempt`);
    assertTransaction(input.transaction, 'sequence-reserved');
    installation.provenance.assertPinnedDeploymentManifest(input.manifest, input.purpose);
    if (!state.reserved.has(input.purpose) ||
        !sameJson(input.manifest, expectedManifest(input.purpose))) {
      throw sessionError(state, 'SERVICE_SCOPE_MISMATCH');
    }
    state.log.push(`root:${input.purpose}`);
    state.manifestAuthorities.push({
      step: 'access',
      purpose: input.purpose,
      manifest: input.manifest,
    });
    state.writes += 1;
    state.borrowed += 1;
    const access = makeAccess(input.purpose, input.manifest, input.transaction);
    state.afterAccessOpened?.();
    return access;
  };
  const commitPurpose = (purpose, input) => {
    assertTransaction(input.transaction, 'sequence-reserved');
    if (state.borrowed !== 0) throw sessionError(state, 'SERVICE_PENDING');
    if (!sameJson(input.manifest, expectedManifest(purpose)) ||
        input.publication.binding.artifactKind !== purpose) {
      throw sessionError(state, 'SERVICE_STALE');
    }
    state.log.push(`commit:${purpose}`);
    state.manifestAuthorities.push({ step: 'commit', purpose, manifest: input.manifest });
    state.writes += 1;
    return Object.freeze({ purpose, committed: true, sequence: input.manifest.releaseSequence });
  };

  const session = {
    component: prepared.component,
    serviceKey: prepared.serviceKey,
    platform: release.platform,
    architecture: release.architecture,
    planArtifactLocation,
    retainDeploymentEnvelope,
    reserveApplicationSequence: (input) => reservePurpose('application', input),
    openArtifactAccess,
    commitApplicationSequence: (input) => commitPurpose('application', input),
    close() {
      if (state.borrowed !== 0) throw sessionError(state, 'SERVICE_PENDING');
      state.sessionCloseCalls += 1;
    },
  };
  if (release.platform === 'win32') {
    session.reserveShawlSequence = (input) => reservePurpose('shawl', input);
    session.commitShawlSequence = (input) => commitPurpose('shawl', input);
  } else {
    session.readApplicationPublication = readApplicationPublication;
  }
  Object.defineProperty(session, 'writes', {
    enumerable: true,
    get: () => state.writes,
  });
  Object.freeze(session);
  const controls = Object.freeze({
    state,
    appendSequenceReserved(transaction) {
      if (transaction.phase !== 'sequence-reserved' || transaction.substep !== 'observed') {
        throw new TypeError('Modeled sequence journal phase');
      }
      state.journal = transaction;
      state.log.push('journal:sequence-reserved');
      state.writes += 1;
    },
  });
  return { session, controls };
}

function transactionFor(release, {
  component = 'bot',
  candidateApplicationFingerprint = release.application.manifestFingerprint,
  phase = 'prepared',
  substep = 'none',
  previousJournalFingerprint = null,
} = {}) {
  const platform = release.platform;
  const old = buildServiceOldProof({
    disposition: 'absent',
    manifestFingerprint: null,
    resourceProof: null,
    applicationManifestFingerprint: null,
    shawlManifestFingerprint: null,
    serviceGeneration: 0,
    activation: 'disabled-not-startable',
  }, platform);
  const candidate = buildServiceCandidateProof({
    disposition: 'release',
    applicationManifestFingerprint: candidateApplicationFingerprint,
    shawlManifestFingerprint: release.shawl?.manifestFingerprint ?? null,
    releaseSequence: release.application.releaseSequence,
    releaseTreeFingerprint: release.application.inventory.treeFingerprint,
    compatibilityFingerprint: canonicalJsonHash(release.application.compatibility),
  }, platform);
  const transition = buildServiceTransitionProof({
    oldFingerprint: old.oldFingerprint,
    candidateFingerprint: candidate.candidateFingerprint,
    expectedBeforeResourceFingerprint: null,
    expectedAfterResourceFingerprint: '3'.repeat(64),
    platformResourceFingerprint: '4'.repeat(64),
    platformState: buildServicePlatformState(platform, 'trial'),
  }, platform);
  const final = buildServiceFinalProof({
    disposition: 'stable',
    manifestFingerprint: '5'.repeat(64),
    resourceProof: '6'.repeat(64),
    applicationManifestFingerprint: candidate.applicationManifestFingerprint,
    shawlManifestFingerprint: candidate.shawlManifestFingerprint,
    serviceGeneration: 1,
    activation: 'enabled',
  }, platform);
  return buildServiceTransaction({
    transactionId: 'acquisition-tx',
    transactionNonce: '7'.repeat(32),
    operation: 'install',
    component,
    serviceKey: serviceKeyForTarget(component === 'bot'
      ? { component }
      : { component, hostId: 'acquisition fixture' }),
    platform,
    architecture: release.architecture,
    serviceGeneration: 1,
    old,
    candidate,
    transition,
    final,
    phase,
    substep,
    previousJournalFingerprint,
  });
}

function sequenceReserved(prepared) {
  return buildServiceTransaction({
    ...prepared,
    phase: 'sequence-reserved',
    substep: 'observed',
    previousJournalFingerprint: prepared.transactionFingerprint,
  });
}

function createHarness(release, sessionOptions = {}, offlineOptions = {}, transactionOptions = {}) {
  const prepared = transactionFor(release, transactionOptions);
  const modeled = modeledSession(release, prepared, sessionOptions);
  const offline = modeledOfflineNative(release, offlineOptions);
  const acquisition = installation.acquisition.createServiceAcquisition({
    session: modeled.session,
    native: offline.native,
    source: release.source,
  });
  return {
    acquisition,
    prepared,
    reserved: sequenceReserved(prepared),
    session: modeled,
    offline,
  };
}

function sessionWithWrites(session, getter) {
  const copy = {};
  for (const [key, descriptor] of Object.entries(
    Object.getOwnPropertyDescriptors(session),
  )) {
    if (key !== 'writes') Object.defineProperty(copy, key, descriptor);
  }
  Object.defineProperty(copy, 'writes', {
    enumerable: true,
    get: getter,
  });
  return Object.freeze(copy);
}

function acquisitionError(code, operation, writes = undefined, ambiguous = false) {
  return (error) => {
    assert.equal(error?.name, 'ServiceAcquisitionError');
    assert.equal(error?.code, code);
    assert.equal(error?.operation, operation);
    if (writes !== undefined) assert.equal(error?.writes, writes);
    else assert.ok(Number.isSafeInteger(error?.writes) && error.writes >= 0);
    assert.equal(error?.ambiguous, ambiguous);
    assert.equal(error?.message, code);
    assert.equal(error?.cause, undefined);
    assert.ok(Buffer.byteLength(error.message, 'utf8') < 128);
    assert.doesNotMatch(error.message, /modeled|private|token|https?:/i);
    return true;
  };
}

async function reserveAndJournal(harness) {
  await harness.acquisition.readManifests();
  const receipt = harness.acquisition.reserve({
    transaction: harness.prepared,
    currentApplicationSequence: 0,
    currentShawlSequence: harness.prepared.platform === 'win32' ? 0 : null,
  });
  harness.session.controls.appendSequenceReserved(harness.reserved);
  return receipt;
}

test('acquisition stays private, frozen, closed-input-only, and captures only the fixed session/native source contracts', async () => {
  const packageJson = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  assert.equal(Object.hasOwn(publicApi, 'createServiceAcquisition'), false);
  assert.equal(Object.hasOwn(packageJson.exports, './service-acquisition'), false);

  const release = buildRelease();
  const harness = createHarness(release);
  assert.equal(Object.isFrozen(harness.acquisition), true);
  assert.deepEqual(Object.keys(harness.acquisition), ['readManifests', 'reserve', 'publish', 'close']);
  await assert.rejects(
    harness.acquisition.close('extra'),
    acquisitionError('SERVICE_ACQUISITION_INVALID', 'close_service_acquisition', 2),
  );
  await harness.acquisition.close();
  assert.equal(harness.session.controls.state.sessionCloseCalls, 0);

  const { session } = modeledSession(release, transactionFor(release));
  const offline = modeledOfflineNative(release);
  for (const invoke of [
    () => installation.acquisition.createServiceAcquisition(),
    () => installation.acquisition.createServiceAcquisition({ session, native: offline.native, source: release.source }, null),
    () => installation.acquisition.createServiceAcquisition({ session, native: offline.native, source: release.source, extra: true }),
    () => installation.acquisition.createServiceAcquisition({ session, native: null, source: release.source }),
    () => installation.acquisition.createServiceAcquisition({ session, native: offline.native, source: { ...release.source, extra: true } }),
    () => installation.acquisition.createServiceAcquisition({
      session,
      native: offline.native,
      source: Object.defineProperty({ ...release.source }, 'kind', {
        enumerable: true,
        get: () => 'offline',
      }),
    }),
    () => installation.acquisition.createServiceAcquisition({
      session,
      native: offline.native,
      source: { kind: 'github-release', tag: 'v1.2.3' },
    }),
  ]) {
    assert.throws(invoke, acquisitionError('SERVICE_ACQUISITION_INVALID', 'create_service_acquisition'));
  }

  const online = installation.acquisition.createServiceAcquisition({
    session,
    native: null,
    source: { kind: 'github-release', tag: 'v1.2.3' },
  });
  await online.close();
});

test('Linux acquisition requires data-method path planning and protected publication lookup before opening any source', () => {
  const release = buildRelease();
  const modeled = modeledSession(release, transactionFor(release), { initialWrites: 0 });
  const offline = modeledOfflineNative(release);
  let getterCalls = 0;
  for (const method of ['planArtifactLocation', 'readApplicationPublication']) {
    for (const descriptor of [
      null,
      { enumerable: true, value: null },
      { enumerable: true, get() { getterCalls += 1; return modeled.session[method]; } },
    ]) {
      const descriptors = Object.getOwnPropertyDescriptors(modeled.session);
      delete descriptors[method];
      if (descriptor !== null) descriptors[method] = descriptor;
      const session = Object.freeze(Object.defineProperties({}, descriptors));
      assert.throws(() => installation.acquisition.createServiceAcquisition({
        session, native: offline.native, source: release.source,
      }), acquisitionError('SERVICE_ACQUISITION_INVALID', 'create_service_acquisition', 0));
      assert.equal(modeled.controls.state.writes, 0);
      assert.deepEqual(modeled.controls.state.log, []);
      assert.deepEqual(modeled.controls.state.applicationPublicationReads, []);
      assert.deepEqual(offline.opened, []);
      assert.equal(offline.handles.size, 0);
    }
  }
  assert.equal(getterCalls, 0);
});

test('factory and runtime diagnostics use a descriptor-safe closed code set', async (t) => {
  const release = buildRelease();
  const prepared = transactionFor(release);
  const modeled = modeledSession(release, prepared);

  await t.test('an offline native prototype trap cannot forward a private-looking code', () => {
    const privateError = new Error('MODELED_PRIVATE_TOKEN');
    privateError.code = 'SERVICE_PRIVATE_TOKEN_ABC';
    privateError.ambiguous = true;
    const hostileNative = new Proxy({}, {
      getPrototypeOf() { throw privateError; },
    });
    assert.throws(
      () => installation.acquisition.createServiceAcquisition({
        session: modeled.session,
        native: hostileNative,
        source: release.source,
      }),
      acquisitionError(
        'SERVICE_ACQUISITION_INVALID',
        'create_service_acquisition',
        2,
      ),
    );

    const getterError = new Error('MODELED_PRIVATE_TOKEN');
    Object.defineProperties(getterError, {
      code: {
        enumerable: true,
        get() { throw new Error('MODELED_PRIVATE_FACTORY_CODE_GETTER'); },
      },
      ambiguous: {
        enumerable: true,
        get() { throw new Error('MODELED_PRIVATE_FACTORY_AMBIGUITY_GETTER'); },
      },
    });
    const getterNative = new Proxy({}, {
      getPrototypeOf() { throw getterError; },
    });
    assert.throws(
      () => installation.acquisition.createServiceAcquisition({
        session: modeled.session,
        native: getterNative,
        source: release.source,
      }),
      acquisitionError(
        'SERVICE_ACQUISITION_INVALID',
        'create_service_acquisition',
        2,
      ),
    );
  });

  await t.test('throwing exception-field getters cannot escape normalization', async () => {
    const exotic = new Error('MODELED_PRIVATE_EXCEPTION');
    Object.defineProperties(exotic, {
      code: {
        enumerable: true,
        get() { throw new Error('MODELED_PRIVATE_CODE_GETTER'); },
      },
      ambiguous: {
        enumerable: true,
        get() { throw new Error('MODELED_PRIVATE_AMBIGUITY_GETTER'); },
      },
    });
    const harness = createHarness(release, { retainFailure: exotic });
    await harness.acquisition.readManifests();
    assert.throws(() => harness.acquisition.reserve({
      transaction: harness.prepared,
      currentApplicationSequence: 0,
      currentShawlSequence: null,
    }), acquisitionError(
      'SERVICE_ACQUISITION_FAILED',
      'reserve_service_acquisition',
      2,
      false,
    ));
    await harness.acquisition.close();
  });

  await t.test('an unknown matching runtime code is replaced by the fixed fallback', async () => {
    const unknown = new Error('MODELED_PRIVATE_RUNTIME');
    unknown.code = 'SERVICE_PRIVATE_TOKEN_ABC';
    unknown.ambiguous = true;
    const harness = createHarness(release, { retainFailure: unknown });
    await harness.acquisition.readManifests();
    assert.throws(() => harness.acquisition.reserve({
      transaction: harness.prepared,
      currentApplicationSequence: 0,
      currentShawlSequence: null,
    }), acquisitionError(
      'SERVICE_ACQUISITION_FAILED',
      'reserve_service_acquisition',
      2,
      false,
    ));
    await harness.acquisition.close();
  });
});

test('invalid initial session write counters always refuse with the last valid count of zero', () => {
  const release = buildRelease();
  const prepared = transactionFor(release);
  const modeled = modeledSession(release, prepared);
  const offline = modeledOfflineNative(release);
  const values = [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, '2', null];
  for (const value of values) {
    const invalidSession = sessionWithWrites(modeled.session, () => value);
    assert.throws(
      () => installation.acquisition.createServiceAcquisition({
        session: invalidSession,
        native: offline.native,
        source: release.source,
      }),
      acquisitionError(
        'SERVICE_ACQUISITION_INVALID',
        'create_service_acquisition',
        0,
      ),
    );
  }
  const throwingSession = sessionWithWrites(modeled.session, () => {
    const error = new Error('MODELED_PRIVATE_WRITES_GETTER');
    error.code = 'SERVICE_PRIVATE_TOKEN_ABC';
    throw error;
  });
  assert.throws(
    () => installation.acquisition.createServiceAcquisition({
      session: throwingSession,
      native: offline.native,
      source: release.source,
    }),
    acquisitionError(
      'SERVICE_ACQUISITION_INVALID',
      'create_service_acquisition',
      0,
    ),
  );
});

test('modeled composition: Linux keeps its original brand despite a cloned retain receipt and orders commit after access close', async () => {
  const release = buildRelease();
  const harness = createHarness(release, { cloneRetainResult: true });
  const read = await harness.acquisition.readManifests();
  assert.equal(Object.isFrozen(read), true);
  assert.equal(read.application.kind, 'application-deployment-manifest');
  assert.equal(read.shawl, null);
  assert.equal(read.applicationPublication, null);
  assert.deepEqual(harness.session.controls.state.applicationPublicationReads, [read.application]);
  assert.equal(Object.isFrozen(read.application), true);
  const entrypoint = release.payload.find((record) => record.path === read.application.entrypoints.bot);
  assert.deepEqual(read.signedEntrypoint, {
    path: entrypoint.path,
    sha256: sha256(entrypoint.bytes),
    size: entrypoint.bytes.length,
  });
  assert.equal(Object.isFrozen(read.signedEntrypoint), true);
  assert.equal(
    installation.provenance.assertPinnedDeploymentManifest(
      read.application,
      'application',
    ),
    read.application,
  );
  assert.throws(
    () => installation.provenance.assertPinnedDeploymentManifest(
      structuredClone(read.application),
      'application',
    ),
    { code: 'DEPLOYMENT_PINNED_PROVENANCE_REQUIRED', writes: 0 },
  );
  assert.deepEqual(harness.offline.opened, [
    release.paths.applicationManifestPath,
    release.paths.applicationSignaturePath,
    release.paths.applicationArchivePath,
  ]);
  assert.deepEqual(harness.session.controls.state.log, [
    'plan:application:bot/src/bot.js',
    `plan:application:${release.application.nativeControl.manifestPath}`,
  ]);
  assert.equal(harness.session.controls.state.writes, 2);
  assert.equal(harness.offline.handles.size, 0);
  release.files.get(release.paths.applicationManifestPath).fill(0);
  release.files.get(release.paths.applicationSignaturePath).fill(0);

  const reserve = harness.acquisition.reserve({
    transaction: harness.prepared,
    currentApplicationSequence: 0,
    currentShawlSequence: null,
  });
  assert.equal(Object.isFrozen(reserve), true);
  assert.equal(reserve.application.purpose, 'application');
  assert.equal(reserve.shawl, null);
  assert.deepEqual(harness.session.controls.state.log, [
    'plan:application:bot/src/bot.js',
    `plan:application:${release.application.nativeControl.manifestPath}`,
    'retain:application',
    'reserve:application',
  ]);
  assert.equal(harness.offline.opened.filter((path) => path === release.paths.applicationArchivePath).length, 1);
  assert.equal(harness.session.controls.state.log.some((entry) => entry.startsWith('root:')), false);
  assert.throws(() => harness.acquisition.reserve({
    transaction: harness.prepared,
    currentApplicationSequence: 0,
    currentShawlSequence: null,
  }), acquisitionError(
    'SERVICE_ACQUISITION_STATE_INVALID',
    'reserve_service_acquisition',
    harness.session.controls.state.writes,
  ));

  harness.session.controls.appendSequenceReserved(harness.reserved);
  const published = await harness.acquisition.publish({ transaction: harness.reserved });
  assert.equal(Object.isFrozen(published), true);
  assert.equal(Object.isFrozen(published.application), true);
  assert.equal(published.application.manifest, read.application);
  assert.equal(published.shawl, null);
  assert.equal(published.application.nativeMetadata.manifestFingerprint, release.application.nativeControl.manifestFingerprint);
  assert.equal(published.application.nativeMetadata.addonBytesVerification, 'required');
  assert.equal(published.application.nativeMetadata.addonLoadVerification, 'required');
  assert.equal(published.application.nativeMetadata.addonExportVerification, 'required');
  assert.ok(harness.session.controls.state.manifestAuthorities
    .filter(({ purpose }) => purpose === 'application')
    .every(({ manifest }) => manifest === read.application));
  const log = harness.session.controls.state.log;
  assert.deepEqual(log.filter((entry) => entry.startsWith('plan:')), [
    'plan:application:bot/src/bot.js',
    `plan:application:${release.application.nativeControl.manifestPath}`,
  ]);
  assert.ok(log.indexOf('plan:application:bot/src/bot.js') < log.indexOf('reserve:application'));
  assert.ok(log.indexOf('journal:sequence-reserved') < log.indexOf('root:application'));
  assert.ok(log.indexOf('root:application') < log.indexOf('stage:application:start'));
  assert.ok(log.indexOf('publish:application') < log.indexOf('access:application:close'));
  assert.ok(log.indexOf('access:application:close') < log.indexOf('commit:application'));
  assert.ok(log.includes(`write:application:${APPLICATION_BUNDLE_INVENTORY_PATH}`));
  assert.ok(log.includes('write:application:native-control/build/Release/native_control.node'));
  assert.ok(log.includes(
    'write:application:node_modules/@gjc-remote/native-control/build/Release/native_control.node',
  ));
  assert.ok(log.includes(
    'write:application:daemon/node_modules/@gjc-remote/native-control/build/Release/native_control.node',
  ));
  assert.equal(harness.session.controls.state.borrowed, 0);
  assert.equal(harness.offline.handles.size, 0);
  const roots = log.filter((entry) => entry.startsWith('root:')).length;
  await assert.rejects(
    harness.acquisition.publish({ transaction: harness.reserved }),
    acquisitionError(
      'SERVICE_ACQUISITION_STATE_INVALID',
      'publish_service_acquisition',
      harness.session.controls.state.writes,
    ),
  );
  assert.equal(
    log.filter((entry) => entry.startsWith('root:')).length,
    roots,
  );
  await harness.acquisition.close();
  assert.equal(harness.session.controls.state.sessionCloseCalls, 0);
});

test('Linux daemon V1 rejects package transactions before retaining the signed manifest', async () => {
  const release = buildRelease();
  const harness = createHarness(release, {}, {}, { component: 'daemon' });
  try {
    const prepared = buildServiceTransaction({
      ...harness.prepared, schemaVersion: 3, evidenceProfile: LINUX_PACKAGE_PROFILE, publicationEvidence: null,
    });
    await assert.rejects(reserveAndJournal({ ...harness, prepared }),
      acquisitionError('SERVICE_ACQUISITION_TRANSACTION_MISMATCH', 'reserve_service_acquisition', 2));
    assert.equal(harness.session.controls.state.retained.size, 0);
  } finally {
    await harness.acquisition.close();
  }
});

test('Linux signed entrypoints publish exact protected locations for both components and architectures', async (t) => {
  for (const architecture of ['x64', 'arm64']) {
    for (const component of ['bot', 'daemon']) {
      const entrypointExecutablePolicy = architecture === 'x64' ? 'forbidden' : 'required';
      await t.test(`${architecture}:${component}:${entrypointExecutablePolicy}`, async () => {
        const release = buildRelease({ architecture, entrypointExecutablePolicy });
        const harness = createHarness(release, { initialWrites: 0 }, {}, { component });
        try {
          const read = await harness.acquisition.readManifests();
          assert.equal(read.applicationPublication, null);
          assert.deepEqual(harness.session.controls.state.applicationPublicationReads, [read.application]);
          const entrypoint = release.payload.find((record) => record.path === read.application.entrypoints[component]);
          assert.deepEqual(read.signedEntrypoint, {
            path: entrypoint.path, sha256: sha256(entrypoint.bytes), size: entrypoint.bytes.length,
          });
          assert.equal(Object.isFrozen(read.signedEntrypoint), true);
          const paths = [entrypoint.path, read.application.nativeControl.manifestPath];
          const plans = paths.map((path) => `plan:application:${path}`);
          assert.deepEqual(harness.session.controls.state.log, plans);
          assert.equal(harness.session.controls.state.writes, 0);
          assert.equal(harness.offline.handles.size, 0);
          const opened = [...harness.offline.opened];

          harness.acquisition.reserve({
            transaction: harness.prepared,
            currentApplicationSequence: 0,
            currentShawlSequence: null,
          });
          assert.deepEqual(harness.offline.opened, opened);
          harness.session.controls.appendSequenceReserved(harness.reserved);
          const published = await harness.acquisition.publish({ transaction: harness.reserved });
          const { binding, locations } = published.application.publication;
          assert.equal(Object.isFrozen(published.application.publication), true);
          assert.equal(Object.isFrozen(binding), true);
          assert.equal(Object.isFrozen(locations), true);
          assert.equal(binding.artifactKind, 'application');
          assert.equal(binding.rootKind, 'releases');
          assert.equal(binding.artifactFingerprint, read.application.archive.sha256);
          assert.notEqual(binding.artifactFingerprint, read.application.manifestFingerprint);
          assert.equal(binding.manifestFingerprint, read.application.manifestFingerprint);
          assert.equal(binding.treeFingerprint, read.application.inventory.treeFingerprint);
          assert.equal(binding.directoryIdentity.kind, 'linux-service-object-v1');
          assert.equal(binding.directoryIdentity.owner, 'uid:0');
          assert.equal(binding.directoryIdentityFingerprint, serviceNativeIdentityFingerprint(binding.directoryIdentity, 'linux'));
          assert.deepEqual(locations.map((location) => location.publishedPath), paths);
          for (const location of locations) {
            const record = release.inventory.payloadEntries.find((candidate) => candidate.path === location.publishedPath);
            assert.equal(Object.isFrozen(location), true);
            assert.equal(location.binding, binding);
            assert.equal(location.absolutePath, `/opt/gjc-remote/releases/${binding.artifactFingerprint}/${record.path}`);
            assert.equal(location.directoryIdentity.kind, 'linux-service-object-v1');
            assert.equal(location.directoryIdentity.profile, 'service-release-directory');
            assert.notDeepEqual(location.directoryIdentity, binding.directoryIdentity);
            assert.equal(location.directoryIdentity.owner, binding.directoryIdentity.owner);
            assert.equal(location.fileIdentity.kind, 'linux-service-object-v1');
            assert.equal(location.fileIdentity.profile, record.executablePolicy === 'required'
              ? 'service-release-executable' : 'service-release-file');
            assert.equal(location.fileIdentity.owner, binding.directoryIdentity.owner);
            assert.equal(location.fileSha256, record.sha256);
            if (record.path === entrypoint.path) assert.equal(location.fileSha256, read.signedEntrypoint.sha256);
            assert.equal(location.writes, 0);
          }
          const { state } = harness.session.controls;
          assert.deepEqual(state.log.filter((entry) => entry.startsWith('plan:')), plans,
            'Linux publication reuses the write-free intents captured before staging');
          assert.ok(state.log.indexOf(plans[1]) < state.log.indexOf('reserve:application'));
          assert.ok(state.log.indexOf('publish:application') < state.log.indexOf('access:application:close'));
          assert.ok(state.log.indexOf('access:application:close') < state.log.indexOf('commit:application'));
          assert.equal(harness.offline.opened.filter((path) => path === release.paths.applicationArchivePath).length, 2);
          assert.equal(state.borrowed, 0);
          assert.equal(harness.offline.handles.size, 0);
        } finally {
          await harness.acquisition.close();
        }
      });
    }
  }
});

test('Linux second-component acquisition reuses independent committed publication proof without absence planning or double-counting writes', async (t) => {
  for (const architecture of ['x64', 'arm64']) {
    await t.test(architecture, async () => {
      const release = buildRelease({ architecture });
      const protectedApplication = modeledProtectedApplication(release);
      const referenceFingerprint = protectedApplication.reference.referenceRecordFingerprint;
      const harness = createHarness(release, {
        initialWrites: 4, protectedApplication,
        mutateIntent: () => assert.fail('an existing protected publication cannot be planned as absent'),
      }, {}, { component: 'daemon' });
      try {
        assert.equal(protectedApplication.reference.component, 'bot');
        assert.equal(protectedApplication.journal.phase, 'committed');
        assert.notEqual(protectedApplication.journal.transactionId, harness.prepared.transactionId);
        const read = await harness.acquisition.readManifests();
        const { state } = harness.session.controls;
        assert.equal(Object.isFrozen(read.applicationPublication), true);
        assert.equal(Object.isFrozen(read.applicationPublication.locations), true);
        assert.deepEqual(read.applicationPublication, observeProtectedApplication(protectedApplication, read.application, 'daemon'));
        assert.deepEqual(state.applicationPublicationReads, [read.application]);
        assert.deepEqual(state.locationPlanAttempts, []);
        assert.deepEqual(state.log, []);
        assert.equal(state.writes, 4);
        assert.equal(state.borrowed, 0);
        assert.equal(harness.offline.handles.size, 0);
        const entrypoint = read.applicationPublication.locations[0];
        assert.equal(entrypoint.publishedPath, read.application.entrypoints.daemon);
        assert.equal(entrypoint.absolutePath, `/opt/gjc-remote/releases/${read.application.archive.sha256}/${entrypoint.publishedPath}`);
        assert.equal(entrypoint.fileSha256, read.signedEntrypoint.sha256);
        assert.notDeepEqual(entrypoint.directoryIdentity, read.applicationPublication.binding.directoryIdentity);

        harness.acquisition.reserve({
          transaction: harness.prepared, currentApplicationSequence: 0, currentShawlSequence: null,
        });
        harness.session.controls.appendSequenceReserved(harness.reserved);
        const beforePublish = state.writes;
        const published = await harness.acquisition.publish({ transaction: harness.reserved });
        assert.notEqual(published.application.publication, read.applicationPublication,
          'publication must independently reobserve the existing protected tree');
        assert.deepEqual(published.application.publication, read.applicationPublication);
        assert.equal(state.writes, beforePublish + release.payload.length + 5,
          'count access, staging, candidate files and one commit, but no immutable publication write');
        assert.equal(state.log.filter((entry) => entry === 'commit:application').length, 1);
        assert.equal(state.log.filter((entry) => entry === 'publish:application').length, 1);
        assert.deepEqual(state.locationPlanAttempts, []);
        assert.equal(state.applicationPublicationReads.length, 1);
        assert.equal(protectedApplication.reference.referenceRecordFingerprint, referenceFingerprint);
        assert.equal(state.borrowed, 0);
        assert.equal(harness.offline.handles.size, 0);
      } finally {
        await harness.acquisition.close();
      }
    });
  }
});

test('Linux acquisition never treats an unreferenced or provisional existing directory as committed reuse authority', async (t) => {
  for (const provisionalOnly of [false, true]) {
    await t.test(provisionalOnly ? 'provisional reference only' : 'no protected reference', async () => {
      const release = buildRelease();
      const protectedApplication = modeledProtectedApplication(release);
      protectedApplication.reference = provisionalOnly
        ? Object.freeze(buildServiceReferenceRecord({
          ...protectedApplication.reference,
          serviceGeneration: 0, current: null, provisional: protectedApplication.reference.current,
        }))
        : null;
      const harness = createHarness(release, { initialWrites: 0, protectedApplication }, {}, { component: 'daemon' });
      try {
        await assert.rejects(harness.acquisition.readManifests(),
          acquisitionError('SERVICE_PENDING', 'read_service_acquisition_manifests', 0, true));
        const { state } = harness.session.controls;
        assert.equal(state.applicationPublicationReads.length, 1);
        assert.deepEqual(state.locationPlanAttempts, [{ purpose: 'application', relativePath: release.application.entrypoints.daemon }]);
        assert.deepEqual(state.log, []);
        assert.equal(state.writes, 0);
        assert.equal(state.borrowed, 0);
        assert.equal(harness.offline.handles.size, 0);
      } finally {
        await harness.acquisition.close();
      }
    });
  }
});

test('Linux acquisition refuses malformed existing publication proof before reservation without falling back to absence', async (t) => {
  const cases = [
    ['missing receipt', () => undefined],
    ['legacy receipt', () => ({ purpose: 'application' })],
    ['invalid binding fingerprint', (receipt) => ({ ...receipt, binding: { ...receipt.binding, bindingFingerprint: '0'.repeat(64) } })],
    ['invalid root identity fingerprint', (receipt) => ({
      ...receipt, binding: { ...receipt.binding, directoryIdentityFingerprint: '0'.repeat(64) },
    })],
    ['missing native manifest location', (receipt) => ({ ...receipt, locations: receipt.locations.slice(0, 1) })],
    ['malformed parent identity', (receipt) => ({
      ...receipt, locations: receipt.locations.map((location) => ({
        ...location, directoryIdentity: { ...location.directoryIdentity, kind: 'win32-service-object-v1' },
      })),
    })],
    ['foreign file owner', (receipt) => ({
      ...receipt, locations: receipt.locations.map((location) => ({
        ...location, fileIdentity: { ...location.fileIdentity, owner: 'uid:1001' },
      })),
    })],
    ['wrong signed digest', (receipt) => ({
      ...receipt, locations: receipt.locations.map((location) => ({ ...location, fileSha256: '0'.repeat(64) })),
    })],
  ];
  for (const [name, mutateApplicationPublication] of cases) {
    await t.test(name, async () => {
      const release = buildRelease();
      const harness = createHarness(release, {
        initialWrites: 6, protectedApplication: modeledProtectedApplication(release), mutateApplicationPublication,
      }, {}, { component: 'daemon' });
      try {
        await assert.rejects(harness.acquisition.readManifests(),
          acquisitionError('SERVICE_ACQUISITION_NATIVE_METADATA_INVALID', 'read_service_acquisition_manifests', 6));
        const { state } = harness.session.controls;
        assert.equal(state.applicationPublicationReads.length, 1);
        assert.deepEqual(state.locationPlanAttempts, []);
        assert.deepEqual(state.log, []);
        assert.equal(state.writes, 6);
        assert.equal(state.borrowed, 0);
        assert.equal(harness.offline.handles.size, 0);
      } finally {
        await harness.acquisition.close();
      }
    });
  }
});

test('Linux reused publication refuses replaced root, parent, file identities or signed bytes after the read-only proof', async (t) => {
  const replaceIdentity = (identity) => Object.freeze({ ...identity, inode: identity.inode === '100' ? '101' : '100' });
  const cases = [
    ['release root', (model) => {
      const directoryIdentity = replaceIdentity(model.binding.directoryIdentity);
      model.binding = Object.freeze(buildServiceArtifactBinding({
        ...model.binding, directoryIdentity,
        directoryIdentityFingerprint: serviceNativeIdentityFingerprint(directoryIdentity, 'linux'),
      }, 'linux'));
    }],
    ...['daemon/src/daemon.js', 'native-control/build/Release/native-control.manifest.json'].flatMap((path) => [
      [`${path}:parent`, (model) => {
        const file = model.files.get(path);
        file.directoryIdentity = replaceIdentity(file.directoryIdentity);
      }],
      [`${path}:file`, (model) => {
        const file = model.files.get(path);
        file.fileIdentity = replaceIdentity(file.fileIdentity);
      }],
      [`${path}:digest`, (model) => {
        const file = model.files.get(path);
        file.bytes = Buffer.from(file.bytes);
        file.bytes[0] ^= 1;
      }],
    ]),
  ];
  for (const [name, replace] of cases) {
    await t.test(name, async () => {
      const release = buildRelease();
      const protectedApplication = modeledProtectedApplication(release);
      const harness = createHarness(release, { initialWrites: 5, protectedApplication }, {}, { component: 'daemon' });
      try {
        const read = await harness.acquisition.readManifests();
        const proofFingerprint = canonicalJsonHash(read.applicationPublication);
        harness.acquisition.reserve({
          transaction: harness.prepared, currentApplicationSequence: 0, currentShawlSequence: null,
        });
        harness.session.controls.appendSequenceReserved(harness.reserved);
        const { state } = harness.session.controls;
        const beforePublish = state.writes;
        replace(protectedApplication);
        assert.equal(canonicalJsonHash(read.applicationPublication), proofFingerprint,
          'the preinspection proof must not alias replaceable native observations');
        await assert.rejects(harness.acquisition.publish({ transaction: harness.reserved }), (error) => {
          acquisitionError('SERVICE_ACQUISITION_NATIVE_METADATA_INVALID', 'publish_service_acquisition')(error);
          assert.equal(error.writes, state.writes);
          assert.equal(error.writes, beforePublish + release.payload.length + 4,
            'preserve staging and file effects exactly, without publication or commit double-counting');
          return true;
        });
        assert.equal(state.log.includes('publish:application'), true);
        assert.equal(state.log.includes('commit:application'), false);
        assert.deepEqual(state.locationPlanAttempts, []);
        assert.equal(state.applicationPublicationReads.length, 1);
        assert.equal(state.borrowed, 0);
        assert.equal(harness.offline.handles.size, 0);
      } finally {
        await harness.acquisition.close();
      }
    });
  }
});

test('modeled composition: Windows retains both envelopes before either floor and publishes application then Shawl', async () => {
  const release = buildRelease({ platform: 'win32' });
  const harness = createHarness(release);
  const read = await harness.acquisition.readManifests();
  assert.equal(read.application.kind, 'application-deployment-manifest');
  assert.equal(read.shawl.kind, 'shawl-deployment-manifest');
  assert.equal(Object.hasOwn(read, 'applicationPublication'), false);
  assert.deepEqual(harness.session.controls.state.applicationPublicationReads, []);
  assert.equal(
    installation.provenance.assertPinnedDeploymentManifest(read.shawl, 'shawl'),
    read.shawl,
  );
  assert.deepEqual(harness.offline.opened, [
    release.paths.applicationManifestPath,
    release.paths.applicationSignaturePath,
    release.paths.shawlManifestPath,
    release.paths.shawlSignaturePath,
    release.paths.applicationArchivePath,
  ]);
  // The read-only archive pre-inspection yields the signed entrypoint digest
  // for launch planning without any store write or reservation.
  const entrypointPath = read.application.entrypoints[harness.prepared.component];
  assert.deepEqual(read.signedEntrypoint, {
    path: entrypointPath,
    sha256: sha256(release.payload.find((item) => item.path === entrypointPath).bytes),
    size: release.payload.find((item) => item.path === entrypointPath).bytes.length,
  });
  assert.equal(Object.isFrozen(read.signedEntrypoint), true);
  assert.equal(harness.offline.handles.size, 0);
  assert.equal(harness.session.controls.state.log.some((entry) => /^(reserve|publish|commit|stage)/.test(entry)), false);
  const reserve = harness.acquisition.reserve({
    transaction: harness.prepared,
    currentApplicationSequence: 1,
    currentShawlSequence: 1,
  });
  assert.equal(reserve.application.purpose, 'application');
  assert.equal(reserve.shawl.purpose, 'shawl');
  assert.deepEqual(harness.session.controls.state.log, [
    'retain:application',
    'retain:shawl',
    'reserve:application',
    'reserve:shawl',
  ]);
  harness.session.controls.appendSequenceReserved(harness.reserved);
  const published = await harness.acquisition.publish({ transaction: harness.reserved });
  assert.equal(published.application.manifest, read.application);
  assert.equal(published.shawl.manifest, read.shawl);
  assert.equal(published.shawl.publication.binding.artifactKind, 'shawl');
  const log = harness.session.controls.state.log;
  for (const purpose of ['application', 'shawl']) {
    const manifest = read[purpose];
    const path = purpose === 'application' ? manifest.entrypoints[harness.prepared.component] : manifest.executable.name;
    const receipt = published[purpose].publication;
    const location = receipt.locations.find((item) => item.publishedPath === path);
    assert.ok(location, 'signed launch file has an observed location');
    assert.equal(location.binding, receipt.binding);
    const bytes = purpose === 'application' ? release.payload.find((item) => item.path === path).bytes : release.shawlBytes;
    assert.equal(location.fileSha256, sha256(bytes));
    if (purpose === 'application') assert.equal(location.fileSha256, read.signedEntrypoint.sha256);
    assert.equal(receipt.binding.artifactFingerprint, purpose === 'application' ? manifest.archive.sha256 : manifest.executable.sha256);
    assert.notEqual(receipt.binding.artifactFingerprint, manifest.manifestFingerprint);
    assert.ok(log.indexOf(`plan:${purpose}:${path}`) < log.indexOf(`publish:${purpose}`));
    assert.equal(location.writes, 0);
  }
  assert.ok(log.indexOf('commit:application') < log.indexOf('root:shawl'));
  assert.ok(log.indexOf('publish:shawl') < log.indexOf('access:shawl:close'));
  assert.ok(log.indexOf('access:shawl:close') < log.indexOf('commit:shawl'));
  assert.equal(harness.session.controls.state.borrowed, 0);
  assert.equal(harness.offline.handles.size, 0);
  await harness.acquisition.close();
});

test('Windows acquisition hashes large inventories during preinspection and publish, and rejects archive tampering', async () => {
  const release = buildRelease({ platform: 'win32', additionalPayloadEntries: 10_000 });
  assert.ok(release.inventory.payloadEntryCount > 10_000);
  assert.equal(release.inventory.payloadEntryCount, release.payload.length);
  assert.throws(() => canonicalJsonHash(release.inventory), {
    name: 'RangeError',
    message: 'JSON exceeds its node limit',
  });
  const expectedInventoryDigest = canonicalJsonHash(release.inventory, INVENTORY_LIMITS);

  const harness = createHarness(
    release,
    { captureApplicationInventoryDigest: true },
    { chunkBytes: 64 * 1024 },
  );
  try {
    const read = await harness.acquisition.readManifests();
    const reservation = harness.acquisition.reserve({
      transaction: harness.prepared,
      currentApplicationSequence: 1,
      currentShawlSequence: 1,
    });
    assert.equal(reservation.application.purpose, 'application');
    assert.equal(reservation.shawl.purpose, 'shawl');
    harness.session.controls.appendSequenceReserved(harness.reserved);

    const published = await harness.acquisition.publish({ transaction: harness.reserved });
    assert.equal(published.application.manifest, read.application);
    assert.equal(published.shawl.manifest, read.shawl);
    assert.equal(
      harness.session.controls.state.applicationInventoryDigest,
      expectedInventoryDigest,
    );
    assert.equal(harness.session.controls.state.borrowed, 0);
    assert.equal(harness.offline.handles.size, 0);
  } finally {
    await harness.acquisition.close();
  }

  const tamperedHarness = createHarness(
    release,
    { captureApplicationInventoryDigest: true },
    { chunkBytes: 64 * 1024 },
  );
  try {
    await tamperedHarness.acquisition.readManifests();
    const reservation = tamperedHarness.acquisition.reserve({
      transaction: tamperedHarness.prepared,
      currentApplicationSequence: 1,
      currentShawlSequence: 1,
    });
    assert.equal(reservation.application.purpose, 'application');
    assert.equal(reservation.shawl.purpose, 'shawl');
    tamperedHarness.session.controls.appendSequenceReserved(tamperedHarness.reserved);

    const tamperedArchive = Buffer.from(release.files.get(release.paths.applicationArchivePath));
    tamperedArchive[0] ^= 1;
    release.files.set(release.paths.applicationArchivePath, tamperedArchive);
    await assert.rejects(
      tamperedHarness.acquisition.publish({ transaction: tamperedHarness.reserved }),
      acquisitionError(
        'DEPLOYMENT_SOURCE_IDENTITY_MISMATCH',
        'publish_service_acquisition',
      ),
    );
    assert.equal(tamperedHarness.session.controls.state.applicationInventoryDigest, null);
    assert.equal(
      tamperedHarness.session.controls.state.log.includes('stage:application:start'),
      false,
    );
    assert.equal(tamperedHarness.session.controls.state.log.includes('publish:application'), false);
    assert.equal(tamperedHarness.session.controls.state.borrowed, 0);
    assert.equal(tamperedHarness.offline.handles.size, 0);
  } finally {
    await tamperedHarness.acquisition.close();
  }
});

test('Windows acquisition refuses altered path intents and publication evidence before committing', async (t) => {
  const cases = [
    ['wrong intent root', { mutateIntent: (intent) => ({ ...intent, rootKind: 'control' }) }, false],
    ['wrong observed path', { mutatePublication: (receipt) => ({
      ...receipt,
      locations: receipt.locations.map((location) => ({ ...location, absolutePath: 'C:\\outside\\entry.js' })),
    }) }, true],
    ['wrong signed file hash', { mutatePublication: (receipt) => ({
      ...receipt,
      locations: receipt.locations.map((location) => ({ ...location, fileSha256: '0'.repeat(64) })),
    }) }, true],
    ['missing location', { mutatePublication: (receipt) => ({
      ...receipt, locations: receipt.locations.slice(1),
    }) }, true],
    ['duplicate location', { mutatePublication: (receipt) => ({
      ...receipt, locations: [...receipt.locations, receipt.locations[0]],
    }) }, true],
    ['foreign location binding', { mutatePublication: (receipt) => ({
      ...receipt,
      locations: receipt.locations.map((location) => ({
        ...location, binding: { ...location.binding, bindingFingerprint: '0'.repeat(64) },
      })),
    }) }, true],
  ];
  for (const [name, options, publicationOccurred] of cases) {
    await t.test(name, async () => {
      const harness = createHarness(buildRelease({ platform: 'win32' }), options);
      try {
        await reserveAndJournal(harness);
        await assert.rejects(
          harness.acquisition.publish({ transaction: harness.reserved }),
          acquisitionError('SERVICE_ACQUISITION_NATIVE_METADATA_INVALID', 'publish_service_acquisition'),
        );
        const { state } = harness.session.controls;
        assert.equal(state.log.includes('publish:application'), publicationOccurred);
        assert.equal(state.log.some((entry) => entry.startsWith('commit:')), false);
        assert.equal(state.borrowed, 0);
        assert.equal(harness.offline.handles.size, 0);
      } finally {
        await harness.acquisition.close();
      }
    });
  }
});

test('Linux acquisition refuses divergent protected path intents during write-free preinspection', async (t) => {
  const cases = [
    ['wrong root kind', (intent) => ({ ...intent, rootKind: 'control' })],
    ['manifest fingerprint used as archive identity', (intent, manifest) => ({ ...intent, artifactFingerprint: manifest.manifestFingerprint })],
    ['wrong signed relative path', (intent) => ({ ...intent, relativePath: intent.relativePath.toUpperCase() })],
    ['caller-controlled root', (intent) => ({ ...intent, absoluteRoot: '/tmp/releases' })],
    ['case-folded root', (intent) => ({ ...intent, absolutePath: intent.absolutePath.replace('/opt/', '/OPT/') })],
    ['case-folded entrypoint', (intent) => ({ ...intent, absolutePath: intent.absolutePath.replace('/bot/', '/Bot/') })],
    ['traversal alias', (intent) => ({ ...intent, absolutePath: intent.absolutePath.replace('/bot/', '/bot/../bot/') })],
    ['repeated separator alias', (intent) => ({ ...intent, absolutePath: intent.absolutePath.replace('/bot/', '/bot//') })],
    ['extra release segment', (intent) => ({ ...intent, absolutePath: intent.absolutePath.replace('/releases/', '/releases/other/') })],
    ['Windows separators', (intent) => ({ ...intent, absolutePath: intent.absolutePath.replaceAll('/', '\\') })],
    ['planner claims a write', (intent) => ({ ...intent, writes: 1 })],
    ['unrecognized intent field', (intent) => ({ ...intent, callerPath: '/tmp/entry.js' })],
  ];
  for (const [name, mutateIntent] of cases) {
    await t.test(name, async () => {
      const release = buildRelease();
      const harness = createHarness(release, { initialWrites: 0, mutateIntent });
      try {
        await assert.rejects(
          harness.acquisition.readManifests(),
          acquisitionError('SERVICE_ACQUISITION_NATIVE_METADATA_INVALID', 'read_service_acquisition_manifests', 0),
        );
        const { state } = harness.session.controls;
        assert.equal(state.writes, 0);
        assert.deepEqual(state.log, ['plan:application:bot/src/bot.js']);
        assert.deepEqual(harness.offline.opened, [
          release.paths.applicationManifestPath,
          release.paths.applicationSignaturePath,
          release.paths.applicationArchivePath,
        ]);
        assert.equal(state.borrowed, 0);
        assert.equal(harness.offline.handles.size, 0);
        assert.throws(() => harness.acquisition.reserve({
          transaction: harness.prepared,
          currentApplicationSequence: 0,
          currentShawlSequence: null,
        }), acquisitionError('SERVICE_ACQUISITION_STATE_INVALID', 'reserve_service_acquisition', 0));
      } finally {
        await harness.acquisition.close();
      }
    });
  }
});

test('Linux acquisition refuses divergent publication evidence without committing or losing prior writes', async (t) => {
  const cases = [
    ['legacy receipt without observed locations', () => ({ purpose: 'application', manifestFingerprint: '0'.repeat(64) })],
    ['wrong observed path', (receipt) => ({
      ...receipt, locations: receipt.locations.map((location) => ({ ...location, absolutePath: '/tmp/entry.js' })),
    })],
    ['case-folded entrypoint', (receipt) => ({
      ...receipt, locations: receipt.locations.map((location) => ({
        ...location, absolutePath: location.absolutePath.replace('/bot/', '/Bot/'),
      })),
    })],
    ['traversal alias', (receipt) => ({
      ...receipt, locations: receipt.locations.map((location) => ({
        ...location, absolutePath: location.absolutePath.replace('/bot/', '/bot/../bot/'),
      })),
    })],
    ['wrong signed file hash', (receipt) => ({
      ...receipt, locations: receipt.locations.map((location) => ({ ...location, fileSha256: '0'.repeat(64) })),
    })],
    ['wrong signed tree', (receipt) => ({ ...receipt, binding: { ...receipt.binding, treeFingerprint: '0'.repeat(64) } })],
    ['manifest fingerprint used as archive identity', (receipt) => ({
      ...receipt, binding: { ...receipt.binding, artifactFingerprint: receipt.binding.manifestFingerprint },
    })],
    ['missing native manifest location', (receipt) => ({ ...receipt, locations: receipt.locations.slice(0, 1) })],
    ['duplicate entrypoint location', (receipt) => ({ ...receipt, locations: [receipt.locations[0], receipt.locations[0]] })],
    ['foreign location binding', (receipt) => ({
      ...receipt, locations: receipt.locations.map((location) => ({
        ...location, binding: { ...location.binding, bindingFingerprint: '0'.repeat(64) },
      })),
    })],
    ['wrong executable policy identity', (receipt) => ({
      ...receipt, locations: receipt.locations.map((location) => ({
        ...location, fileIdentity: { ...location.fileIdentity, profile: 'service-release-executable' },
      })),
    })],
    ['foreign file owner', (receipt) => ({
      ...receipt, locations: receipt.locations.map((location) => ({
        ...location, fileIdentity: { ...location.fileIdentity, owner: 'uid:1001' },
      })),
    })],
    ['foreign containing directory owner', (receipt) => ({
      ...receipt, locations: receipt.locations.map((location) => ({
        ...location, directoryIdentity: { ...location.directoryIdentity, owner: 'uid:1001' },
      })),
    })],
    ['Windows file identity', (receipt) => ({
      ...receipt, locations: receipt.locations.map((location) => ({
        ...location, fileIdentity: { ...location.fileIdentity, kind: 'win32-service-object-v1' },
      })),
    })],
    ['observation claims a write', (receipt) => ({
      ...receipt, locations: receipt.locations.map((location) => ({ ...location, writes: 1 })),
    })],
  ];
  for (const [name, mutatePublication] of cases) {
    await t.test(name, async () => {
      const harness = createHarness(buildRelease(), { mutatePublication });
      try {
        await reserveAndJournal(harness);
        const priorWrites = harness.session.controls.state.writes;
        await assert.rejects(
          harness.acquisition.publish({ transaction: harness.reserved }),
          (error) => {
            acquisitionError('SERVICE_ACQUISITION_NATIVE_METADATA_INVALID', 'publish_service_acquisition')(error);
            assert.equal(error.writes, harness.session.controls.state.writes);
            assert.ok(error.writes > priorWrites);
            return true;
          },
        );
        const { state } = harness.session.controls;
        assert.equal(state.log.includes('publish:application'), true);
        assert.equal(state.log.some((entry) => entry.startsWith('commit:')), false);
        assert.equal(state.borrowed, 0);
        assert.equal(harness.offline.handles.size, 0);
      } finally {
        await harness.acquisition.close();
      }
    });
  }
});

test('read-only archive inspection cannot open staging roots or republish assets before reservation and the sequence-reserved journal', async (t) => {
  await t.test('before reserve', async () => {
    const release = buildRelease();
    const harness = createHarness(release);
    await harness.acquisition.readManifests();
    const opened = [...harness.offline.opened];
    await assert.rejects(
      harness.acquisition.publish({ transaction: harness.reserved }),
      acquisitionError('SERVICE_ACQUISITION_STATE_INVALID', 'publish_service_acquisition', 2),
    );
    assert.deepEqual(harness.offline.opened, opened);
    assert.equal(harness.offline.opened.filter((path) => path === release.paths.applicationArchivePath).length, 1);
    assert.equal(harness.session.controls.state.log.some((entry) => entry.startsWith('root:')), false);
    await harness.acquisition.close();
  });

  await t.test('floor reserved but journal not advanced', async () => {
    const release = buildRelease();
    const harness = createHarness(release);
    await harness.acquisition.readManifests();
    const opened = [...harness.offline.opened];
    harness.acquisition.reserve({
      transaction: harness.prepared,
      currentApplicationSequence: 0,
      currentShawlSequence: null,
    });
    const writes = harness.session.controls.state.writes;
    await assert.rejects(
      harness.acquisition.publish({ transaction: harness.reserved }),
      acquisitionError('SERVICE_PENDING', 'publish_service_acquisition', writes),
    );
    assert.deepEqual(harness.offline.opened, opened);
    assert.equal(harness.offline.opened.filter((path) => path === release.paths.applicationArchivePath).length, 1);
    assert.equal(harness.session.controls.state.log.includes('root:application'), false);
    await harness.acquisition.close();
  });
});

test('genuine isolated signature failures and transaction identity forks refuse before reservation or staging', async (t) => {
  await t.test('wrong-purpose signature', async () => {
    const release = buildRelease({ platform: 'win32' });
    release.files.set(
      release.paths.applicationSignaturePath,
      release.files.get(release.paths.shawlSignaturePath),
    );
    const harness = createHarness(release);
    await assert.rejects(
      harness.acquisition.readManifests(),
      acquisitionError(
        'DEPLOYMENT_MANIFEST_INVALID',
        'read_service_acquisition_manifests',
        2,
      ),
    );
    assert.equal(harness.session.controls.state.log.length, 0);
    assert.equal(harness.offline.opened.includes(release.paths.applicationArchivePath), false);
    assert.equal(harness.offline.handles.size, 0);
    await harness.acquisition.close();
  });

  await t.test('tampered signature', async () => {
    const release = buildRelease();
    const signature = JSON.parse(
      release.files.get(release.paths.applicationSignaturePath).toString('utf8'),
    );
    signature.signature = Buffer.alloc(64).toString('base64');
    release.files.set(release.paths.applicationSignaturePath, canonicalJsonBytes(signature));
    const harness = createHarness(release, { initialWrites: 5 });
    await assert.rejects(
      harness.acquisition.readManifests(),
      acquisitionError('DEPLOYMENT_SIGNATURE_INVALID', 'read_service_acquisition_manifests', 5),
    );
    assert.equal(harness.session.controls.state.log.length, 0);
    assert.equal(harness.offline.opened.includes(release.paths.applicationArchivePath), false);
    assert.equal(harness.offline.handles.size, 0);
    await harness.acquisition.close();
  });

  await t.test('foreign same-key-id signature', async () => {
    const foreign = await createPinnedDeploymentInstallation({ keyIds: ['deployment-test'] });
    try {
      const release = buildRelease();
      release.files.set(
        release.paths.applicationSignaturePath,
        foreign.signManifest(release.application).signatureBytes,
      );
      const harness = createHarness(release);
      await assert.rejects(
        harness.acquisition.readManifests(),
        acquisitionError('DEPLOYMENT_SIGNATURE_INVALID', 'read_service_acquisition_manifests', 2),
      );
      assert.equal(harness.session.controls.state.log.length, 0);
      assert.equal(harness.offline.opened.includes(release.paths.applicationArchivePath), false);
      await harness.acquisition.close();
    } finally {
      foreign.dispose();
    }
  });

  await t.test('candidate fingerprint fork', async () => {
    const release = buildRelease();
    const prepared = transactionFor(release, {
      candidateApplicationFingerprint: '0'.repeat(64),
    });
    const modeled = modeledSession(release, prepared);
    const offline = modeledOfflineNative(release);
    const acquisition = installation.acquisition.createServiceAcquisition({
      session: modeled.session,
      native: offline.native,
      source: release.source,
    });
    await acquisition.readManifests();
    const opened = [...offline.opened];
    await assert.rejects(async () => acquisition.reserve({
      transaction: prepared,
      currentApplicationSequence: 0,
      currentShawlSequence: null,
    }), acquisitionError('SERVICE_SCOPE_MISMATCH', 'reserve_service_acquisition', 2));
    assert.deepEqual(offline.opened, opened);
    assert.equal(offline.opened.filter((path) => path === release.paths.applicationArchivePath).length, 1);
    assert.deepEqual(modeled.controls.state.log, [
      'plan:application:bot/src/bot.js',
      `plan:application:${release.application.nativeControl.manifestPath}`,
    ]);
    assert.equal(modeled.controls.state.writes, 2);
    assert.equal(offline.handles.size, 0);
    await acquisition.close();
  });
});

test('Linux signed archive preinspection refuses corruption and missing declared payload before any reservation or store write', async (t) => {
  const cases = [
    ['signed archive digest mismatch', {}, 'DEPLOYMENT_SOURCE_IDENTITY_MISMATCH', (release) => {
      const corrupted = Buffer.from(release.archiveBytes);
      corrupted[corrupted.length - 1] ^= 1;
      release.files.set(release.paths.applicationArchivePath, corrupted);
    }],
    ['invalid archive', { invalidArchive: true }, /^SERVICE_ARCHIVE_/, null],
    ['missing signed bot entrypoint', {
      omit: ['bot/src/bot.js'],
    }, 'SERVICE_ARCHIVE_INVENTORY_INVALID', null],
    ['missing signed daemon entrypoint', {
      omit: ['daemon/src/daemon.js'],
    }, 'SERVICE_ARCHIVE_INVENTORY_INVALID', null],
    ['missing declared native manifest', {
      omit: ['native-control/build/Release/native-control.manifest.json'],
    }, 'SERVICE_ARCHIVE_INVENTORY_INVALID', null],
  ];
  for (const [name, releaseOptions, expectedCode, mutate] of cases) {
    await t.test(name, async () => {
      const release = buildRelease(releaseOptions);
      mutate?.(release);
      const harness = createHarness(release, { initialWrites: 0 });
      try {
        await assert.rejects(harness.acquisition.readManifests(), (error) => {
          if (expectedCode instanceof RegExp) assert.match(error.code, expectedCode);
          else assert.equal(error.code, expectedCode);
          acquisitionError(error.code, 'read_service_acquisition_manifests', 0)(error);
          return true;
        });
        const { state } = harness.session.controls;
        assert.equal(state.writes, 0);
        assert.deepEqual(state.log, []);
        assert.equal(state.borrowed, 0);
        assert.equal(harness.offline.handles.size, 0);
        assert.throws(() => harness.acquisition.reserve({
          transaction: harness.prepared,
          currentApplicationSequence: 0,
          currentShawlSequence: null,
        }), acquisitionError('SERVICE_ACQUISITION_STATE_INVALID', 'reserve_service_acquisition', 0));
      } finally {
        await harness.acquisition.close();
      }
    });
  }
});

test('native digest, bundled trust and missing native metadata all fail before immutable publication', async (t) => {
  const cases = [
    ['native addon digest mismatch', { nativeAddonMismatch: true }, 'SERVICE_ACQUISITION_NATIVE_AUTHORITY_INVALID', null],
    ['native addon lacks executable policy', {
      addonExecutablePolicy: 'forbidden',
    }, 'SERVICE_ACQUISITION_NATIVE_METADATA_INVALID', null],
    ['missing primary runtime alias', {
      omitPrimaryAlias: true,
    }, 'SERVICE_ACQUISITION_NATIVE_METADATA_INVALID', null],
    ['primary runtime alias is missing a root file', {
      omit: [
        'node_modules/@gjc-remote/native-control/build/Release/native-control.manifest.json.sig',
      ],
    }, 'SERVICE_ACQUISITION_NATIVE_METADATA_INVALID', null],
    ['primary runtime alias has an extra file', {
      extraPrimaryAliasFile: true,
    }, 'SERVICE_ACQUISITION_NATIVE_METADATA_INVALID', null],
    ['primary runtime alias differs from root native subtree', {
      corruptPrimaryAlias: true,
    }, 'SERVICE_ACQUISITION_NATIVE_METADATA_INVALID', null],
    ['nested runtime alias differs from root native subtree', {
      corruptNestedAlias: true,
    }, 'SERVICE_ACQUISITION_NATIVE_METADATA_INVALID', null],
    ['Windows folded noncanonical runtime alias', {
      platform: 'win32',
      windowsFoldedPrimaryAlias: true,
    }, 'SERVICE_ACQUISITION_NATIVE_METADATA_INVALID', null],
    ['Linux alias marker regular file', {
      aliasMarkerFile: true,
    }, 'SERVICE_ACQUISITION_NATIVE_METADATA_INVALID', null],
    ['Windows alias marker regular file', {
      platform: 'win32',
      aliasMarkerFile: true,
    }, 'SERVICE_ACQUISITION_NATIVE_METADATA_INVALID', null],
    ['Linux node_modules-only shadow alias', {
      nodeModulesOnlyShadowAlias: true,
    }, 'SERVICE_ACQUISITION_NATIVE_METADATA_INVALID', null],
    ['Windows node_modules-only shadow alias', {
      platform: 'win32',
      nodeModulesOnlyShadowAlias: true,
    }, 'SERVICE_ACQUISITION_NATIVE_METADATA_INVALID', null],
    ['bundled native trust mismatch', { bundledTrustMismatch: true }, 'NATIVE_PROVENANCE_TRUST_INVALID', null],
    ['missing native signature', {
      omit: ['native-control/build/Release/native-control.manifest.json.sig'],
    }, 'SERVICE_ACQUISITION_NATIVE_METADATA_INVALID', null],
  ];
  for (const [name, releaseOptions, expectedCode, mutate] of cases) {
    await t.test(name, async () => {
      const release = buildRelease(releaseOptions);
      mutate?.(release);
      const harness = createHarness(release);
      await reserveAndJournal(harness);
      const beforePublishWrites = harness.session.controls.state.writes;
      await assert.rejects(
        harness.acquisition.publish({ transaction: harness.reserved }),
        (error) => {
          if (expectedCode instanceof RegExp) assert.match(error.code, expectedCode);
          else assert.equal(error.code, expectedCode);
          assert.equal(error.operation, 'publish_service_acquisition');
          assert.equal(error.writes, harness.session.controls.state.writes);
          assert.ok(error.writes >= beforePublishWrites);
          assert.equal(error.cause, undefined);
          return true;
        },
      );
      assert.equal(
        harness.session.controls.state.log.some((entry) => entry.startsWith('publish:')),
        false,
      );
      assert.equal(
        harness.session.controls.state.log.some((entry) => entry.startsWith('commit:')),
        false,
      );
      assert.equal(harness.session.controls.state.borrowed, 0);
      assert.equal(harness.offline.handles.size, 0);
      await harness.acquisition.close();
    });
  }
});

test('Linux V1 streams every file in archive order across empty, small and large siblings', async () => {
  const limit = 1024 * 1024;
  const file = (path, size) => ({ path, bytes: Buffer.alloc(size, 42), executablePolicy: 'forbidden' });
  const release = buildRelease({
    additionalPayloadEntries: 17,
    extraPayload: [
      file('bounds/a', limit - 1), file('bounds/b', 1), file('bounds/c', 0),
      file('bounds/d', 1), file('bounds/e', 1), file('bounds/large', limit + 1),
      file('bounds/f', limit), file('bounds/sub/g', 2), file('bounds/h', 0),
      file('tail/a', 0), file('tail/b', 0),
    ],
  });
  const harness = createHarness(release);
  await reserveAndJournal(harness);
  const result = await harness.acquisition.publish({ transaction: harness.reserved });
  const { log } = harness.session.controls.state;
  assert.equal(result.application.nativeMetadata.manifestFingerprint, release.application.nativeControl.manifestFingerprint);
  const written = log.filter((entry) => entry.startsWith('write:application:'))
    .map((entry) => entry.slice('write:application:'.length));
  assert.deepEqual(written, [APPLICATION_BUNDLE_INVENTORY_PATH, ...release.payload.map(({ path }) => path)]);
  assert.ok(log.includes('commit:application'));
  await harness.acquisition.close();
});

async function rejectStreamPublication(harness, code, ambiguous = false) {
  const { state } = harness.session.controls;
  await reserveAndJournal(harness);
  await assert.rejects(harness.acquisition.publish({ transaction: harness.reserved }), (error) => {
    if (code instanceof RegExp) assert.match(error.code, code);
    else assert.equal(error.code, code);
    assert.equal(error.operation, 'publish_service_acquisition');
    assert.equal(error.ambiguous, ambiguous);
    assert.equal(error.writes, state.writes);
    return true;
  });
  await harness.acquisition.close();
  assert.equal(state.borrowed, 0);
  assert.equal(harness.offline.handles.size, 0);
  assert.equal(state.log.some((entry) => /^(publish|commit):/.test(entry)), false);
  return state;
}

test('Linux V1 stops dispatch after cancellation, expiry, malformed archive or uncertain writes', async (t) => {
  for (const mode of ['close', 'expire', 'close and fail', 'expire and fail', 'fail']) {
    await t.test(mode, async (t) => {
      const now = Date.now();
      let elapsed = 0;
      t.mock.method(Date, 'now', () => now + elapsed);
      let closing;
      const uncertain = mode.endsWith('fail');
      let calls = 0;
      const harness = createHarness(buildRelease(), {
        onWrite(state) {
          if (++calls !== 2) return;
          if (mode.startsWith('close')) closing = harness.acquisition.close();
          if (mode.startsWith('expire')) elapsed = 10 * 60_000;
          if (uncertain) throw sessionError(state, 'SERVICE_MANUAL_CLEANUP', true);
        },
      });
      const code = uncertain
        ? 'SERVICE_MANUAL_CLEANUP'
        : mode === 'close' ? 'SERVICE_ACQUISITION_CLOSED' : 'SERVICE_ACQUISITION_DEADLINE_EXCEEDED';
      await rejectStreamPublication(harness, code, uncertain);
      await closing;
      assert.equal(calls, 2);
    });
  }
  await t.test('corrupt archive trailer prevents publication after streaming', async () => {
    const harness = createHarness(buildRelease({ additionalPayloadEntries: 16 }), {
      corruptConsume: true,
    });
    await rejectStreamPublication(harness, /^SERVICE_ARCHIVE_/);
  });
  await t.test('tail failure is not retried during cleanup', async () => {
    const harness = createHarness(buildRelease({ additionalPayloadEntries: 2 }), {
      onWrite(state, path) {
        if (path.startsWith('large-inventory/')) throw sessionError(state, 'SERVICE_MANUAL_CLEANUP', true);
      },
    });
    const state = await rejectStreamPublication(harness, 'SERVICE_MANUAL_CLEANUP', true);
    assert.equal(state.log.filter((line) => line.startsWith('write:application:large-inventory/')).length, 1);
  });
  await t.test('streamed native metadata still requires pinned trust', async () => {
    const harness = createHarness(buildRelease({ bundledTrustMismatch: true }));
    const state = await rejectStreamPublication(harness, 'NATIVE_PROVENANCE_TRUST_INVALID');
    assert.ok(state.log.includes('write:application:native-control/build/Release/native-control.manifest.json'));
  });
});

test('errors retain cumulative session writes and preserve manual-cleanup ambiguity without double counting', async (t) => {
  await t.test('pure parser error during preinspection preserves earlier caller writes without reserving', async () => {
    const release = buildRelease({ invalidArchive: true });
    const harness = createHarness(release, { initialWrites: 4 });
    const priorWrites = harness.session.controls.state.writes;
    await assert.rejects(
      harness.acquisition.readManifests(),
      (error) => {
        assert.match(error.code, /^SERVICE_ARCHIVE_/);
        assert.equal(error.operation, 'read_service_acquisition_manifests');
        assert.equal(error.writes, harness.session.controls.state.writes);
        assert.equal(error.writes, priorWrites);
        assert.equal(error.ambiguous, false);
        return true;
      },
    );
    assert.deepEqual(harness.session.controls.state.log, []);
    assert.equal(harness.session.controls.state.borrowed, 0);
    assert.equal(harness.offline.handles.size, 0);
    await harness.acquisition.close();
  });

  await t.test('manual cleanup from candidate publication dominates and remains exact', async () => {
    const release = buildRelease();
    const harness = createHarness(release, { failPublish: true });
    await reserveAndJournal(harness);
    await assert.rejects(
      harness.acquisition.publish({ transaction: harness.reserved }),
      (error) => {
        assert.equal(error.code, 'SERVICE_MANUAL_CLEANUP');
        assert.equal(error.operation, 'publish_service_acquisition');
        assert.equal(error.writes, harness.session.controls.state.writes);
        assert.equal(error.ambiguous, true);
        assert.equal(error.cause, undefined);
        return true;
      },
    );
    assert.equal(harness.session.controls.state.log.includes('commit:application'), false);
    await harness.acquisition.close();
  });

  await t.test('manual cleanup from a pass-two file write survives parser wrapping', async () => {
    const release = buildRelease();
    const harness = createHarness(release, {
      failWritePath: 'daemon/src/daemon.js',
    });
    await reserveAndJournal(harness);
    await assert.rejects(
      harness.acquisition.publish({ transaction: harness.reserved }),
      acquisitionError(
        'SERVICE_MANUAL_CLEANUP',
        'publish_service_acquisition',
        undefined,
        true,
      ),
    );
    assert.equal(harness.session.controls.state.log.includes('publish:application'), false);
    assert.equal(harness.session.controls.state.log.includes('commit:application'), false);
    await harness.acquisition.close();
  });

  await t.test('access close failure blocks sequence commit', async () => {
    const release = buildRelease();
    const harness = createHarness(release, { failAccessClose: true });
    await reserveAndJournal(harness);
    await assert.rejects(
      harness.acquisition.publish({ transaction: harness.reserved }),
      acquisitionError(
        'SERVICE_MANUAL_CLEANUP',
        'publish_service_acquisition',
        undefined,
        true,
      ),
    );
    assert.equal(harness.session.controls.state.log.includes('commit:application'), false);
    await assert.rejects(
      harness.acquisition.close(),
      acquisitionError('SERVICE_MANUAL_CLEANUP', 'close_service_acquisition', undefined, true),
    );
  });
});

test('synchronous close failures are retried instead of being cached permanently', async (t) => {
  await t.test('artifact access close fails once, then cleanup releases the borrow', async () => {
    const release = buildRelease();
    const harness = createHarness(release, {
      accessCloseFailures: 1,
      accessCloseFailureCode: 'SERVICE_IO_FAILED',
    });
    await reserveAndJournal(harness);
    await assert.rejects(
      harness.acquisition.publish({ transaction: harness.reserved }),
      acquisitionError(
        'SERVICE_IO_FAILED',
        'publish_service_acquisition',
      ),
    );
    assert.equal(
      harness.session.controls.state.log.filter((entry) =>
        entry === 'access:application:close').length,
      2,
    );
    assert.equal(harness.session.controls.state.borrowed, 0);
    assert.doesNotThrow(() => harness.session.session.close());
    await harness.acquisition.close();
  });

  await t.test('offline source close fails once during bootstrap, then retries its native closer', async () => {
    const release = buildRelease();
    const prepared = transactionFor(release);
    const modeled = modeledSession(release, prepared);
    let acquisition;
    let closing;
    let triggered = false;
    const offline = modeledOfflineNative(release, {
      chunkBytes: 1,
      closeFailurePath: release.paths.applicationManifestPath,
      closeFailures: 1,
      onReadChunk() {
        if (triggered) return;
        triggered = true;
        closing = acquisition.close();
      },
    });
    acquisition = installation.acquisition.createServiceAcquisition({
      session: modeled.session,
      native: offline.native,
      source: release.source,
    });
    await assert.rejects(
      acquisition.readManifests(),
      acquisitionError(
        'SERVICE_ACQUISITION_CLOSED',
        'read_service_acquisition_manifests',
        2,
      ),
    );
    await closing;
    assert.equal(offline.remainingCloseFailures, 0);
    assert.ok(
      offline.closeAttempts.filter((path) =>
        path === release.paths.applicationManifestPath).length >= 2,
    );
    assert.equal(offline.handles.size, 0);
    assert.equal(modeled.controls.state.sessionCloseCalls, 0);
    await acquisition.close();
  });
});

test('early close cancels the source stream, unwinds reader/access ownership, and never closes the caller session', async () => {
  const gate = { entered: deferred(), release: deferred() };
  const release = buildRelease();
  const harness = createHarness(release, { stageGate: gate });
  await reserveAndJournal(harness);
  const publishing = harness.acquisition.publish({ transaction: harness.reserved });
  await gate.entered.promise;
  const closing = harness.acquisition.close();
  gate.release.resolve();
  await assert.rejects(
    publishing,
    acquisitionError('SERVICE_ACQUISITION_CLOSED', 'publish_service_acquisition'),
  );
  await closing;
  assert.equal(harness.offline.handles.size, 0);
  assert.equal(harness.session.controls.state.borrowed, 0);
  assert.equal(harness.session.controls.state.log.includes('publish:application'), false);
  assert.equal(harness.session.controls.state.log.includes('commit:application'), false);
  assert.equal(harness.session.controls.state.sessionCloseCalls, 0);
});

test('fixed acquisition deadline closes the offline source and forbids later work without a clock injection seam', async (t) => {
  const timers = [];
  t.mock.method(globalThis, 'setTimeout', (callback, milliseconds) => {
    const timer = {
      callback,
      milliseconds,
      cleared: false,
      unrefCalled: false,
      unref() { this.unrefCalled = true; return this; },
    };
    timers.push(timer);
    return timer;
  });
  t.mock.method(globalThis, 'clearTimeout', (timer) => { timer.cleared = true; });
  const release = buildRelease();
  const harness = createHarness(release);
  assert.equal(timers.length, 1);
  assert.equal(timers[0].milliseconds, 10 * 60_000);
  assert.equal(timers[0].unrefCalled, true);
  await harness.acquisition.readManifests();
  const opened = [...harness.offline.opened];
  timers[0].callback();
  await Promise.resolve();
  assert.throws(
    () => harness.acquisition.reserve({
      transaction: harness.prepared,
      currentApplicationSequence: 0,
      currentShawlSequence: null,
    }),
    acquisitionError(
      'SERVICE_ACQUISITION_DEADLINE_EXCEEDED',
      'reserve_service_acquisition',
      2,
    ),
  );
  assert.deepEqual(harness.offline.opened, opened);
  assert.equal(harness.offline.opened.filter((path) => path === release.paths.applicationArchivePath).length, 1);
  assert.equal(harness.session.controls.state.sessionCloseCalls, 0);
  await harness.acquisition.close();
});

test('deadline crossing inside openArtifactAccess closes the acquired borrow before rejecting', async (t) => {
  const timers = [];
  t.mock.method(globalThis, 'setTimeout', (callback, milliseconds) => {
    const timer = {
      callback,
      milliseconds,
      cleared: false,
      unref() { return this; },
    };
    timers.push(timer);
    return timer;
  });
  t.mock.method(globalThis, 'clearTimeout', (timer) => { timer.cleared = true; });
  const release = buildRelease();
  const harness = createHarness(release);
  await reserveAndJournal(harness);
  assert.equal(timers.length, 1);
  harness.session.controls.state.afterAccessOpened = () => timers[0].callback();
  await assert.rejects(
    harness.acquisition.publish({ transaction: harness.reserved }),
    (error) => {
      assert.equal(error.code, 'SERVICE_ACQUISITION_DEADLINE_EXCEEDED');
      assert.equal(error.operation, 'publish_service_acquisition');
      assert.equal(error.writes, harness.session.controls.state.writes);
      assert.equal(error.ambiguous, false);
      return true;
    },
  );
  assert.equal(harness.session.controls.state.borrowed, 0);
  assert.equal(harness.offline.handles.size, 0);
  assert.equal(
    harness.session.controls.state.log.includes('stage:application:start'),
    false,
  );
  assert.doesNotThrow(() => harness.session.session.close());
  assert.equal(harness.session.controls.state.sessionCloseCalls, 1);
  await harness.acquisition.close();
  assert.equal(harness.session.controls.state.sessionCloseCalls, 1);
});

test('phase, tuple, one-use and closed-state guards fail before new source or root activity', async (t) => {
  await t.test('read rejects a reentrant operation without opening a second source', async () => {
    const release = buildRelease();
    const harness = createHarness(release);
    const first = harness.acquisition.readManifests();
    await assert.rejects(
      harness.acquisition.readManifests(),
      acquisitionError('SERVICE_PENDING', 'read_service_acquisition_manifests', 2),
    );
    await first;
    assert.deepEqual(harness.offline.opened, [
      release.paths.applicationManifestPath,
      release.paths.applicationSignaturePath,
      release.paths.applicationArchivePath,
    ]);
    assert.equal(harness.offline.handles.size, 0);
    await harness.acquisition.close();
  });

  await t.test('reserve requires prepared/none and platform-specific Shawl sequence shape', async () => {
    const release = buildRelease();
    const harness = createHarness(release);
    await harness.acquisition.readManifests();
    const planned = [...harness.session.controls.state.log];
    assert.throws(() => harness.acquisition.reserve({
      transaction: harness.reserved,
      currentApplicationSequence: 0,
      currentShawlSequence: null,
    }), acquisitionError('SERVICE_ACQUISITION_TRANSACTION_MISMATCH', 'reserve_service_acquisition', 2));
    assert.throws(() => harness.acquisition.reserve({
      transaction: harness.prepared,
      currentApplicationSequence: -1,
      currentShawlSequence: null,
    }), acquisitionError('SERVICE_ACQUISITION_INVALID', 'reserve_service_acquisition', 2));
    assert.throws(() => harness.acquisition.reserve({
      transaction: harness.prepared,
      currentApplicationSequence: 0,
      currentShawlSequence: 0,
    }), acquisitionError('SERVICE_ACQUISITION_INVALID', 'reserve_service_acquisition', 2));
    assert.deepEqual(harness.session.controls.state.log, planned);
    assert.equal(harness.session.controls.state.writes, 2);
    await harness.acquisition.close();

    const windowsRelease = buildRelease({ platform: 'win32' });
    const windows = createHarness(windowsRelease);
    await windows.acquisition.readManifests();
    assert.throws(() => windows.acquisition.reserve({
      transaction: windows.prepared,
      currentApplicationSequence: 0,
      currentShawlSequence: null,
    }), acquisitionError('SERVICE_ACQUISITION_INVALID', 'reserve_service_acquisition', 2));
    assert.equal(windows.session.controls.state.log.length, 0);
    await windows.acquisition.close();
  });

  await t.test('publish requires the exact reserved transaction identity and observed journal phase', async () => {
    const release = buildRelease();
    const harness = createHarness(release);
    await reserveAndJournal(harness);
    const different = buildServiceTransaction({
      ...harness.reserved,
      transactionId: 'different-tx',
      transactionNonce: '8'.repeat(32),
    });
    await assert.rejects(
      harness.acquisition.publish({ transaction: different }),
      acquisitionError('SERVICE_ACQUISITION_TRANSACTION_MISMATCH', 'publish_service_acquisition'),
    );
    assert.equal(harness.session.controls.state.log.includes('root:application'), false);
    await harness.acquisition.close();
  });

  await t.test('read is single-use and close is idempotent', async () => {
    const release = buildRelease();
    const harness = createHarness(release);
    await harness.acquisition.readManifests();
    await assert.rejects(
      harness.acquisition.readManifests(),
      acquisitionError('SERVICE_ACQUISITION_STATE_INVALID', 'read_service_acquisition_manifests', 2),
    );
    const opened = harness.offline.opened.length;
    await harness.acquisition.close();
    await harness.acquisition.close();
    await assert.rejects(
      harness.acquisition.readManifests(),
      acquisitionError('SERVICE_ACQUISITION_CLOSED', 'read_service_acquisition_manifests', 2),
    );
    assert.equal(harness.offline.opened.length, opened);
    assert.equal(harness.session.controls.state.sessionCloseCalls, 0);
  });
});
