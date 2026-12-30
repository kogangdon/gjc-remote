// Signed application and Shawl releases with a modeled read-only native source,
// shared by the acquisition tests and the joined bot tests. Keys belong to a
// fixture installation only; this is not evidence for a real release or host.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { Header } from 'tar';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import {
  APPLICATION_BUNDLE_INVENTORY_PATH, SHAWL_UPSTREAM, buildApplicationDeploymentManifest, buildBundleInventory,
  buildDeploymentCompatibility, buildShawlDeploymentManifest, WINDOWS_SERVICE_BOOTSTRAP_EXTERNAL_BUN_CONFIG,
  WINDOWS_SERVICE_BOOTSTRAP_RUNTIME_POLICIES, windowsServiceBootstrapClosureFingerprint,
} from '@gjc-remote/shared/deployment-envelope';
import { capabilities, capabilitySignatures, contractRevision } from '../src/capabilities.js';

const BLOCK_BYTES = 512;
const TAR_END = Buffer.alloc(BLOCK_BYTES * 2);
export const INVENTORY_LIMITS = Object.freeze({
  maxBytes: 32 * 1024 * 1024,
  maxDepth: 16,
  maxNodes: 600_032,
});
export const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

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

const BOOTSTRAP_GUARD = 'node_modules/@gjc-remote/native-control/src/service-bootstrap.js';
const BOOTSTRAP_GUARD_BYTES = Buffer.from('export const guard = true;\n');

// The signed guard metadata that the Windows host needs to derive a launch.
function windowsBootstrapMetadata() {
  const staticClosure = [{ relativePath: BOOTSTRAP_GUARD, sha256: sha256(BOOTSTRAP_GUARD_BYTES) }];
  return {
    schemaVersion: 1, guardPath: BOOTSTRAP_GUARD, staticClosure,
    staticClosureFingerprint: windowsServiceBootstrapClosureFingerprint(staticClosure),
    runtimePolicies: {
      bot: { ...WINDOWS_SERVICE_BOOTSTRAP_RUNTIME_POLICIES.bot },
      daemon: { ...WINDOWS_SERVICE_BOOTSTRAP_RUNTIME_POLICIES.daemon },
    },
    externalBunConfig: { ...WINDOWS_SERVICE_BOOTSTRAP_EXTERNAL_BUN_CONFIG },
  };
}

export function buildSignedRelease(installation, {
  platform = 'linux',
  architecture = 'x64',
  omit = [],
  invalidArchive = false,
  nativeAddonMismatch = false,
  nativeBuild = '',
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
  shawlBuild = '',
  windowsBootstrap = false,
} = {}) {
  const releaseVersion = '1.2.3';
  const addonBytes = Buffer.from(`modeled-${platform}-${architecture}-native-addon${nativeBuild}`);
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
    // Every alias of the package must carry the same files.
    ...(windowsBootstrap ? [{
      path: 'native-control/src/service-bootstrap.js',
      bytes: BOOTSTRAP_GUARD_BYTES,
      executablePolicy: 'forbidden',
    }] : []),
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
    ...(windowsBootstrap ? { windowsServiceBootstrap: windowsBootstrapMetadata() } : {}),
  });
  const signedApplication = installation.signManifest(application);

  const shawlBytes = platform === 'win32'
    ? Buffer.from(`modeled Shawl 1.9.0 executable${shawlBuild}`)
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

export function modeledFileFacts(path, bytes, platform, ordinal) {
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

export function modeledOfflineNative(release, {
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
