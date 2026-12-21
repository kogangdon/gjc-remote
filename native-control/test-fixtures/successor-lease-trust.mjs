import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Header } from 'tar';
import { registerHooks } from 'node:module';
import { FIRST_INSTALL_FIXED } from '../../scripts/linux-first-install-snapshot.mjs';
import { gzipSync } from 'node:zlib';
import { execFileSync } from 'node:child_process';
import { posix, win32 } from 'node:path';
import { performance } from 'node:perf_hooks';
import { setImmediate } from 'node:timers/promises';
import { types } from 'node:util';
import { runInThisContext } from 'node:vm';
import * as deploymentEnvelope from '../../shared/deployment-envelope.js';
import * as deploymentFormatRegistry from '../../shared/deployment-format-registry.js';
import * as strictJson from '../../shared/strict-json.js';
import * as admissionEnvelope from '../../shared/admission-envelope.js';
import * as genesisEnvelope from '../../shared/genesis-envelope.js';
import * as mappingEnvelope from '../../shared/mapping-envelope.js';
import * as lifecycle from '../../shared/service-lifecycle-envelope.js';
import * as recoveryEnvelope from '../../shared/recovery-envelope.js';
import * as publicationEnvelope from '../../shared/publication-envelope.js';
import * as successorEnvelope from '../../shared/successor-envelope.js';
import * as workspaceLifecycleEnvelope from '../../shared/workspace-lifecycle-envelope.js';
import {
  collectBunPackageClosure,
  parseBunProductionLock,
  resolveBunProductionClosure,
  SERVICE_PRODUCTION_WORKSPACES,
} from '../src/service-production-closure.js';
import { createServiceNative } from '../src/service-platform-dependencies.js';
import { verifyFirstInstallEnvironment } from '../src/service-linux-first-install-config.js';
import { FIRST_INSTALL_ARCHIVE, FIRST_INSTALL_MANIFEST } from '../src/service-linux-install-candidate.js';
import { createFirstInstallPublicationGuardInternal } from '../src/service-linux-publication-protection.js';
import {
  assertSdkExternalStateContract,
  deriveSdkExternalStateContract,
  SDK_EXTERNAL_STATE_REQUIREMENTS,
} from '../src/service-sdk-contract.js';
import { openLinuxFirstInstallArchive } from '../src/service-archive.js';
import { contractRevision, capabilities, capabilitySignatures } from '../src/capabilities.js';
import { createPinnedDeploymentInstallation } from './pinned-deployment-installation.mjs';
import { createSuccessorLeaseProofFromCandidates } from './successor-lease-proof.mjs';

const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const inventoryPath = deploymentEnvelope.APPLICATION_BUNDLE_INVENTORY_PATH;
const inventoryLimits = Object.freeze({ maxBytes: 32 * 1024 * 1024, maxDepth: 16, maxNodes: 600_032 });
const tarBlockBytes = 512;
const tarEnd = Buffer.alloc(tarBlockBytes * 2);
const releaseVersion = '0.4.0-rc.16';
const sdkName = SDK_EXTERNAL_STATE_REQUIREMENTS.packageName;
const sdkVersion = SDK_EXTERNAL_STATE_REQUIREMENTS.packageVersion;
const sdkIdentity = `${sdkName}@${sdkVersion}`;
const sdkLeafIntegrity = `sha512-${Buffer.alloc(64, 0x41).toString('base64')}`;
const utilityName = '@gajae-code/utils';
const utilityFiles = new Map(['package.json', 'src/dirs.ts', 'src/env-file.ts'].map(path =>
  [path, readFileSync(new URL(`../../node_modules/${utilityName}/${path}`, import.meta.url))]));
const utility = JSON.parse(utilityFiles.get('package.json'));
const sdkDependencies = { [utilityName]: utility.version };
const leaves = Object.entries(utility.dependencies).map(([name, range]) =>
  ({ name, version: range.replace(/^\^/, ''), type: 'module' }));

function sourceBytes() {
  return new Map([
    [SDK_EXTERNAL_STATE_REQUIREMENTS.sourceRoots.settings, Buffer.from('synthetic settings source\n')],
    [SDK_EXTERNAL_STATE_REQUIREMENTS.sourceRoots.model, Buffer.from('synthetic model source\n')],
    [SDK_EXTERNAL_STATE_REQUIREMENTS.sourceRoots.auth, Buffer.from('synthetic auth source\n')],
    [SDK_EXTERNAL_STATE_REQUIREMENTS.sourceRoots.session, Buffer.from('export const CURRENT_SESSION_VERSION = 5;\n')],
    ['src/config/config-schema-version.ts', Buffer.from('export const CONFIG_SCHEMA_VERSION = 2;\n')],
  ]);
}

function archiveEntry(path, bytes, executablePolicy) {
  const header = new Header({
    path,
    mode: executablePolicy === 'required' ? 0o755 : 0o644,
    uid: 0,
    gid: 0,
    size: bytes.length,
    mtime: new Date(0),
    type: 'File',
    linkpath: '',
    uname: '',
    gname: '',
    devmaj: 0,
    devmin: 0,
  });
  header.encode();
  const padding = Buffer.alloc((tarBlockBytes - (bytes.length % tarBlockBytes)) % tarBlockBytes);
  return Buffer.concat([Buffer.from(header.block), bytes, padding]);
}

function compileLinuxCandidateInspector(installation) {
  const source = readFileSync(new URL('../src/service-compatibility.js', import.meta.url), 'utf8');
  const bodyStart = source.indexOf('const SDK_INVENTORY_LIMITS =');
  if (bodyStart < 0) throw new Error('successor lease compatibility source anchor');
  const body = source.slice(bodyStart).replace(/^export /gm, '');
  const dependencies = {
    createHash,
    execFileSync,
    posix,
    win32,
    APPLICATION_BUNDLE_INVENTORY_PATH: deploymentEnvelope.APPLICATION_BUNDLE_INVENTORY_PATH,
    DEPLOYMENT_ENVELOPE_LIMITS: deploymentEnvelope.DEPLOYMENT_ENVELOPE_LIMITS,
    LINUX_FIRST_INSTALL_SCOPE_ROOT_IDS: deploymentEnvelope.LINUX_FIRST_INSTALL_SCOPE_ROOT_IDS,
    buildBundleInventory: deploymentEnvelope.buildBundleInventory,
    assertFirstServiceInstallCompatible: deploymentEnvelope.assertFirstServiceInstallCompatible,
    assertFirstServiceInstallSdkContentCompatible: deploymentEnvelope.assertFirstServiceInstallSdkContentCompatible,
    assertReleaseTransitionCompatible: deploymentEnvelope.assertReleaseTransitionCompatible,
    validateApplicationDeploymentManifest: deploymentEnvelope.validateApplicationDeploymentManifest,
    validateBundleInventory: deploymentEnvelope.validateBundleInventory,
    DEPLOYMENT_FORMAT_REGISTRY: deploymentFormatRegistry.DEPLOYMENT_FORMAT_REGISTRY,
    canonicalJsonHash: strictJson.canonicalJsonHash,
    isHex64: strictJson.isHex64,
    parseCanonicalJsonBytes: strictJson.parseCanonicalJsonBytes,
    parseStrictJsonBytes: strictJson.parseStrictJsonBytes,
    utf8Compare: strictJson.utf8Compare,
    admissionEnvelope,
    genesisEnvelope,
    mappingEnvelope,
    LINUX_PACKAGE_PROFILE: lifecycle.LINUX_PACKAGE_PROFILE,
    serviceNativeIdentityFingerprint: lifecycle.serviceNativeIdentityFingerprint,
    serviceConfigurationFingerprint: lifecycle.serviceConfigurationFingerprint,
    validateServiceArtifactBinding: lifecycle.validateServiceArtifactBinding,
    validateServiceArtifactFileFacts: lifecycle.validateServiceArtifactFileFacts,
    serviceRolesFingerprint: lifecycle.serviceRolesFingerprint,
    validateServiceKey: lifecycle.validateServiceKey,
    validateServiceNativeIdentity: lifecycle.validateServiceNativeIdentity,
    validateServiceRoles: lifecycle.validateServiceRoles,
    win32PhysicalSecurityIdentityFingerprint: lifecycle.win32PhysicalSecurityIdentityFingerprint,
    isControlRoot: mappingEnvelope.isControlRoot,
    isLegacyRetainedWrapper: mappingEnvelope.isLegacyRetainedWrapper,
    isManagedV1Wrapper: mappingEnvelope.isManagedV1Wrapper,
    validateManagedMappingRecord: mappingEnvelope.validateManagedMappingRecord,
    validateManagedChannelsV2: mappingEnvelope.validateManagedChannelsV2,
    validateManualCleanup: recoveryEnvelope.validateManualCleanup,
    recoveryEnvelope,
    publicationEnvelope,
    successorEnvelope,
    parseBunProductionLock,
    resolveBunProductionClosure,
    collectBunPackageClosure,
    SERVICE_PRODUCTION_WORKSPACES,
    validateManagedHistoryMarker: successorEnvelope.validateManagedHistoryMarker,
    validateWorkspaceLifecycleCheckpoint: workspaceLifecycleEnvelope.validateWorkspaceLifecycleCheckpoint,
    validateWorkspaceLifecycleHead: workspaceLifecycleEnvelope.validateWorkspaceLifecycleHead,
    validateWorkspaceLifecycleTransaction: workspaceLifecycleEnvelope.validateWorkspaceLifecycleTransaction,
    createServiceNative,
    assertPinnedDeploymentManifest: installation.provenance.assertPinnedDeploymentManifest,
    readDeploymentInputFile: installation.provenance.readDeploymentInputFile,
    verifyPinnedDeploymentProvenance: installation.provenance.verifyPinnedDeploymentProvenance,
    verifyPinnedNativeBuildManifest: installation.nativeProvenance.verifyPinnedNativeBuildManifest,
    verifyFirstInstallEnvironment,
    FIRST_INSTALL_ARCHIVE,
    FIRST_INSTALL_MANIFEST,
    createFirstInstallPublicationGuardInternal,
    assertSdkExternalStateContract,
    SDK_EXTERNAL_STATE_REQUIREMENTS,
  };
  const names = Object.keys(dependencies).join(', ');
  const compile = runInThisContext(`(dependencies) => {
    const { ${names} } = dependencies;
    ${body}
    return Object.freeze({ inspectLinuxCandidate, readLinuxPublicationSelection, scanLinuxPublicationTree,
      linuxCaptureLimit, SERVICE_COMPATIBILITY_LIMITS });
  }`);
  return compile(dependencies);
}

function compileLinuxSuccessorPublication(installation, compatibility) {
  const source = readFileSync(new URL('../src/service-linux-successor-publication.js', import.meta.url), 'utf8');
  const bodyStart = source.indexOf('const aborted =');
  if (bodyStart < 0) throw new Error('successor lease publication source anchor');
  const body = source.slice(bodyStart).replace('export async function inspectLinuxSuccessorPublication',
    'async function inspectLinuxSuccessorPublication');
  const compile = runInThisContext(`(dependencies) => {
    const { performance, setImmediate, types, APPLICATION_BUNDLE_INVENTORY_PATH, DEPLOYMENT_ENVELOPE_LIMITS,
      isHex64, serviceNativeIdentityFingerprint, validateServiceArtifactBinding, validateServiceRoles,
      assertPinnedDeploymentManifest, inspectLinuxCandidate, readLinuxPublicationSelection,
      scanLinuxPublicationTree, SERVICE_COMPATIBILITY_LIMITS } = dependencies;
    ${body}
    return inspectLinuxSuccessorPublication;
  }`);
  return compile({
    performance,
    setImmediate,
    types,
    APPLICATION_BUNDLE_INVENTORY_PATH: deploymentEnvelope.APPLICATION_BUNDLE_INVENTORY_PATH,
    DEPLOYMENT_ENVELOPE_LIMITS: deploymentEnvelope.DEPLOYMENT_ENVELOPE_LIMITS,
    isHex64: strictJson.isHex64,
    serviceNativeIdentityFingerprint: lifecycle.serviceNativeIdentityFingerprint,
    validateServiceArtifactBinding: lifecycle.validateServiceArtifactBinding,
    validateServiceRoles: lifecycle.validateServiceRoles,
    assertPinnedDeploymentManifest: installation.provenance.assertPinnedDeploymentManifest,
    inspectLinuxCandidate: compatibility.inspectLinuxCandidate,
    readLinuxPublicationSelection: compatibility.readLinuxPublicationSelection,
    scanLinuxPublicationTree: compatibility.scanLinuxPublicationTree,
    SERVICE_COMPATIBILITY_LIMITS: compatibility.SERVICE_COMPATIBILITY_LIMITS,
  });
}

function applicationCompatibility(sdkExternalStateContractFingerprint) {
  return deploymentEnvelope.buildDeploymentCompatibility({
    bot: { domains: [{ domain: 'bot-mapping-reader',
      readableFormats: ['channels:gjc-management-channels/v2'],
      writableFormats: ['channels:gjc-management-channels/v2'] }] },
    daemon: {
      domains: [
        { domain: 'daemon-app-session', readableFormats: ['session-v1'], writableFormats: ['session-v1'] },
        { domain: 'workspace-lifecycle', readableFormats: ['workspace-v1'], writableFormats: ['workspace-v1'] },
      ],
      sdkExternalStateContractFingerprint,
    },
  });
}

function sdkContract(source, sdkPackage) {
  const metadata = (pkg) => {
    const bytes = strictJson.canonicalJsonBytes(pkg);
    return { path: 'package.json', size: bytes.length, sha256: hash(bytes), executablePolicy: 'forbidden' };
  };
  const sdkPackageFiles = [...source].map(([path, bytes]) => ({ path, size: bytes.length,
    sha256: hash(bytes), executablePolicy: 'forbidden' }));
  const edge = ({ name, version }) => ({ kind: 'dependency', name, targetIdentity: `${name}@${version}` });
  const packages = [
    { identity: sdkIdentity, integrity: SDK_EXTERNAL_STATE_REQUIREMENTS.lockIntegrity, files: [metadata(sdkPackage), ...sdkPackageFiles],
      edges: [edge(utility)] },
    { identity: edge(utility).targetIdentity, integrity: sdkLeafIntegrity, edges: leaves.map(edge),
      files: [...utilityFiles].map(([path, bytes]) => ({ path, size: bytes.length, sha256: hash(bytes), executablePolicy: 'forbidden' })) },
    ...leaves.map(pkg => ({ identity: edge(pkg).targetIdentity, integrity: sdkLeafIntegrity, files: [metadata(pkg)], edges: [] })),
  ];
  return {
    external: deriveSdkExternalStateContract({ packages,
      configSchemaVersionSource: source.get('src/config/config-schema-version.ts'),
      sessionManagerSource: source.get(SDK_EXTERNAL_STATE_REQUIREMENTS.sourceRoots.session) }),
    packages,
  };
}

function fixtureLock(workspaces) {
  return Buffer.from(JSON.stringify({
    lockfileVersion: 1,
    configVersion: 0,
    workspaces,
    packages: {
      '@gjc-remote/bot': ['@gjc-remote/bot@workspace:bot'],
      '@gjc-remote/daemon': ['@gjc-remote/daemon@workspace:daemon'],
      '@gjc-remote/native-control': ['@gjc-remote/native-control@workspace:native-control'],
      '@gjc-remote/shared': ['@gjc-remote/shared@workspace:shared'],
      [sdkName]: [sdkIdentity, '', { dependencies: sdkDependencies },
        SDK_EXTERNAL_STATE_REQUIREMENTS.lockIntegrity],
      [utilityName]: [`${utilityName}@${utility.version}`, '', { dependencies: utility.dependencies }, sdkLeafIntegrity],
      ...Object.fromEntries(leaves.map(({ name, version }) => [name, [`${name}@${version}`, '', {}, sdkLeafIntegrity]])),
    },
  }));
}

async function buildSyntheticLinuxSdkRelease(installation, candidateInspector, variant, {
  corruptNativeSignature = false,
  packageBinding = false,
} = {}) {
  const sdkSources = sourceBytes();
  const sharedPackage = { name: '@gjc-remote/shared', version: releaseVersion, type: 'module' };
  const nativePackage = {
    name: '@gjc-remote/native-control', version: '2.1.0', type: 'module',
    dependencies: { '@gjc-remote/shared': releaseVersion },
    nativeControlContract: { version: 5, revision: contractRevision, napi: 8,
      platforms: ['linux-x64', 'linux-arm64', 'win32-x64'] },
  };
  const workspaceDependencies = {
    bot: { '@gjc-remote/native-control': '*', '@gjc-remote/shared': releaseVersion },
    daemon: { [sdkName]: sdkVersion, '@gjc-remote/native-control': '*', '@gjc-remote/shared': releaseVersion },
    'native-control': nativePackage.dependencies,
    shared: {},
  };
  const workspacePackages = {
    '': { name: 'gjc-remote', version: releaseVersion },
    bot: { name: '@gjc-remote/bot', version: releaseVersion, dependencies: workspaceDependencies.bot },
    daemon: { name: '@gjc-remote/daemon', version: releaseVersion, dependencies: workspaceDependencies.daemon },
    'native-control': { name: '@gjc-remote/native-control', version: nativePackage.version,
      dependencies: workspaceDependencies['native-control'] },
    shared: { name: '@gjc-remote/shared', version: releaseVersion, dependencies: workspaceDependencies.shared },
  };
  const bunLockBytes = fixtureLock(workspacePackages);
  const sdkPackage = { name: sdkName, version: sdkVersion, type: 'module', dependencies: sdkDependencies };
  const sdk = sdkContract(sdkSources, sdkPackage);
  const botPackage = { name: '@gjc-remote/bot', version: releaseVersion, type: 'module',
    dependencies: workspaceDependencies.bot };
  const daemonPackage = { name: '@gjc-remote/daemon', version: releaseVersion, type: 'module',
    dependencies: workspaceDependencies.daemon };
  const sourceWorkspacePackage = { name: 'gjc-remote', version: releaseVersion, private: true,
    workspaces: ['bot', 'daemon', 'native-control', 'shared'] };
  const nativeAddon = Buffer.from(`synthetic native addon ${variant}\n`);
  const nativeManifestBytes = strictJson.canonicalJsonBytes({
    contractVersion: 5,
    contractRevision,
    package: '@gjc-remote/native-control',
    version: nativePackage.version,
    napi: 8,
    platform: 'linux',
    arch: 'x64',
    addon: 'native_control.node',
    sha256: hash(nativeAddon),
    capabilities,
    capabilitySignatures,
  });
  const nativeSignatureBytes = installation.signNativeManifest(nativeManifestBytes);
  if (corruptNativeSignature) {
    const signature = strictJson.parseCanonicalJsonBytes(nativeSignatureBytes);
    signature.signature = Buffer.alloc(64).toString('base64');
    nativeSignatureBytes.set(strictJson.canonicalJsonBytes(signature));
  }
  const nativeFiles = new Map([
    ['native-control/package.json', strictJson.canonicalJsonBytes(nativePackage)],
    ['native-control/build/Release/native-control.manifest.json', nativeManifestBytes],
    ['native-control/build/Release/native-control.manifest.json.sig', nativeSignatureBytes],
    ['native-control/build/Release/native_control.node', nativeAddon],
    ['native-control/release-keys/trusted.json', installation.bundledNativeTrustBytes],
  ]);
  const payloads = new Map([
    ['package.json', strictJson.canonicalJsonBytes(sourceWorkspacePackage)],
    ['bun.lock', bunLockBytes],
    ['bot/package.json', strictJson.canonicalJsonBytes(botPackage)],
    ['bot/src/bot.js', Buffer.from(`export const bot = ${JSON.stringify(variant)};\n`)],
    ['daemon/package.json', strictJson.canonicalJsonBytes(daemonPackage)],
    ['daemon/src/daemon.js', Buffer.from(`export const daemon = ${JSON.stringify(variant)};\n`)],
    ['native-control/package.json', nativeFiles.get('native-control/package.json')],
    ['shared/package.json', strictJson.canonicalJsonBytes(sharedPackage)],
    ['node_modules/@gjc-remote/shared/package.json', strictJson.canonicalJsonBytes(sharedPackage)],
    ['node_modules/@gajae-code/coding-agent/package.json', strictJson.canonicalJsonBytes(sdkPackage)],
    ...leaves.map(pkg => [`node_modules/${pkg.name}/package.json`, strictJson.canonicalJsonBytes(pkg)]),
    ...[...utilityFiles].map(([path, bytes]) => [`node_modules/${utilityName}/${path}`, bytes]),
  ]);
  for (const [path, bytes] of sdkSources) payloads.set(`node_modules/@gajae-code/coding-agent/${path}`, bytes);
  for (const [path, bytes] of nativeFiles) {
    const relative = path.slice('native-control/'.length);
    payloads.set(`native-control/${relative}`, bytes);
    payloads.set(`node_modules/@gjc-remote/native-control/${relative}`, bytes);
    payloads.set(`daemon/node_modules/@gjc-remote/native-control/${relative}`, bytes);
  }
  const payloadEntries = [...payloads].map(([path, bytes]) => ({ path, size: bytes.length, sha256: hash(bytes),
    executablePolicy: path.endsWith('/native_control.node') ? 'required' : 'forbidden' }));
  const inventory = deploymentEnvelope.buildBundleInventory({ payloadEntries }, { platform: 'linux' });
  const inventoryBytes = strictJson.canonicalJsonBytes(inventory, inventoryLimits);
  const archiveBytes = gzipSync(Buffer.concat([
    archiveEntry(inventoryPath, inventoryBytes, 'forbidden'),
    ...inventory.payloadEntries.map((entry) => archiveEntry(entry.path, payloads.get(entry.path), entry.executablePolicy)),
    tarEnd,
  ]));
  archiveBytes[9] = 255; // Portable gzip OS marker required by the service archive contract.
  const applicationManifest = deploymentEnvelope.buildApplicationDeploymentManifest({
    signingKeyId: 'successor-lease-test-key',
    releaseId: `v${releaseVersion}`,
    releaseVersion,
    releaseSequence: variant === 'original' ? 15 : variant === 'successor' ? 16 : 17,
    source: { repository: deploymentEnvelope.APPLICATION_DEPLOYMENT_REPOSITORY,
      tag: `v${releaseVersion}`, commit: 'a'.repeat(40), tree: 'b'.repeat(40), bunLockSha256: hash(bunLockBytes) },
    target: { platform: 'linux', architecture: 'x64' },
    archive: { name: `gjc-remote-service-${releaseVersion}-linux-x64.tar.gz`, mediaType: 'application/gzip',
      byteLength: archiveBytes.length, sha256: hash(archiveBytes), entryCount: inventory.payloadEntryCount + 1 },
    inventory: { path: inventoryPath, byteLength: inventoryBytes.length, sha256: hash(inventoryBytes),
      payloadEntryCount: inventory.payloadEntryCount, unpackedPayloadBytes: inventory.unpackedPayloadBytes,
      treeFingerprint: inventory.treeFingerprint },
    entrypoints: { bot: 'bot/src/bot.js', daemon: 'daemon/src/daemon.js' },
    runtimes: { node: { minimumVersion: '26.0.0' }, bun: { minimumVersion: '1.4.0' } },
    nativeControl: { manifestPath: 'native-control/build/Release/native-control.manifest.json',
      manifestFingerprint: hash(nativeManifestBytes), contractVersion: 5, contractRevision },
    wireCapabilities: ['gate_presentation_v1'],
    compatibility: applicationCompatibility(sdk.external.sdkContract.sdkExternalStateContractFingerprint),
  });
  const signed = installation.signManifest(applicationManifest);
  const pinned = installation.provenance.verifyPinnedDeploymentProvenance({ purpose: 'application',
    manifestBytes: signed.manifestBytes, signatureBytes: signed.signatureBytes,
    platform: 'linux', architecture: 'x64' });
  const archive = await openLinuxFirstInstallArchive({ manifest: pinned.manifest,
    chunks: (async function* chunks() { yield archiveBytes; }()) });
  const captured = new Map();
  try {
    await archive.consume(async (entry, chunks) => {
      const selected = candidateInspector.linuxCaptureLimit(entry.path) !== null;
      const parts = [];
      for await (const bytes of chunks) if (selected) parts.push(Buffer.from(bytes));
      if (selected) captured.set(entry.path, Buffer.concat(parts));
    });
    const candidate = Object.freeze({ manifest: pinned.manifest, inspection: archive.inspection });
    const directoryIdentity = Object.freeze({ profile: 'service-release-directory', kind: 'linux-service-object-v1',
      device: '64768', inode: variant === 'original' ? '91002' : variant === 'successor' ? '91003' : '91004',
      mode: 0o40550, owner: 'uid:0', securitySha256: hash(`release-root:${variant}`) });
    const binding = lifecycle.buildServiceArtifactBinding({ artifactKind: 'application', rootKind: 'releases',
      artifactFingerprint: pinned.manifest.archive.sha256, manifestFingerprint: pinned.manifest.manifestFingerprint,
      treeFingerprint: pinned.manifest.inventory.treeFingerprint, directoryIdentity,
      directoryIdentityFingerprint: lifecycle.serviceNativeIdentityFingerprint(directoryIdentity, 'linux', 'service-release-directory') }, 'linux');
    const packageBindingRecord = packageBinding ? {
      ...binding,
      schemaVersion: 3,
      evidenceProfile: lifecycle.LINUX_PACKAGE_PROFILE,
      layoutSha256: hash(`layout:${variant}`),
      settlementFingerprint: hash(`settlement:${variant}`),
      bindingFingerprint: null,
    } : binding;
    if (packageBindingRecord !== binding) {
      packageBindingRecord.bindingFingerprint = lifecycle.serviceArtifactBindingFingerprint(packageBindingRecord);
    }
    const finalBinding = lifecycle.validateServiceArtifactBinding(packageBindingRecord, 'linux');
    const publicationPayloads = new Map(payloads);
    publicationPayloads.set(inventoryPath, inventoryBytes);
    return Object.freeze({ candidate, binding: finalBinding, captured,
      payloads: publicationPayloads, manifestBytes: Buffer.from(signed.manifestBytes),
      signatureBytes: Buffer.from(signed.signatureBytes), sdkExternalStateContractFingerprint:
        sdk.external.sdkContract.sdkExternalStateContractFingerprint });
  } finally {
    await archive.close();
  }
}

export async function createSuccessorLeaseTrustFixture() {
  const installation = await createPinnedDeploymentInstallation({ keyIds: ['successor-lease-test-key'],
    includeNativeProvenance: true });
  let disposed = false;
  const dispose = () => {
    if (disposed) return;
    installation.dispose();
    disposed = true;
  };
  try {
    const candidateInspector = compileLinuxCandidateInspector(installation);
    const original = await buildSyntheticLinuxSdkRelease(installation, candidateInspector, 'original', { packageBinding: true });
    const successor = await buildSyntheticLinuxSdkRelease(installation, candidateInspector, 'successor');
    const badNativeSignature = await buildSyntheticLinuxSdkRelease(installation, candidateInspector, 'bad-native-signature', {
      corruptNativeSignature: true,
    });
    const inspectLinuxSuccessorPublication = compileLinuxSuccessorPublication(installation, candidateInspector);
    const createProof = (release = successor, originalBinding = original.binding, journalInspector) => createSuccessorLeaseProofFromCandidates({
      originalBinding, journalInspector,
      binding: release.binding,
      originalCandidate: original.candidate,
      candidate: release.candidate,
      originalPayloads: original.payloads,
      payloads: release.payloads,
      inspectLinuxSuccessorPublication,
    });
    return Object.freeze({
      original,
      successor,
      badNativeSignature,
      inspectLinuxCandidate: candidateInspector.inspectLinuxCandidate,
      inspectLinuxSuccessorPublication,
      createProof,
      dispose,
    });
  } catch (error) {
    dispose();
    throw error;
  }
}

// Only the two public G1 pins differ in this isolated test module graph.
// The production snapshot, journal, and floor validation code stays intact.
export async function pinnedFloorModules(original) {
  const suffix = `?testRelease=${original.binding.manifestFingerprint}`;
  const snapshot = new URL('../../scripts/linux-first-install-snapshot.mjs', import.meta.url).href;
  const journal = new URL('../../scripts/linux-successor-journal.mjs', import.meta.url).href;
  const hooks = registerHooks({
    resolve(specifier, context, next) {
      if (context.parentURL?.endsWith(suffix)) {
        if (specifier.endsWith('/linux-first-install-stage.mjs') || specifier.endsWith('/linux-first-install-snapshot.mjs')) {
          return { url: snapshot + suffix, shortCircuit: true };
        }
        if (specifier.endsWith('/linux-successor-journal.mjs')) return { url: journal + suffix, shortCircuit: true };
      }
      return next(specifier, context);
    },
    load(url, context, next) {
      const loaded = next(url, context);
      if (url !== snapshot + suffix) return loaded;
      const source = loaded.source.toString()
        .replace(FIRST_INSTALL_FIXED.applicationFingerprint, original.binding.manifestFingerprint)
        .replace(FIRST_INSTALL_FIXED.archiveSha256, original.binding.artifactFingerprint);
      return { ...loaded, source };
    },
  });
  try {
    const report = await import(`./successor-floor.mjs${suffix}`);
    const generator = await import(`../../scripts/test-fixtures/linux-successor-journal.mjs${suffix}`);
    const inspector = await import(journal + suffix);
    return { report, generator, inspector };
  } finally {
    hooks.deregister();
  }
}
