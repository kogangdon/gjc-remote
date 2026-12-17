import { createHash } from 'node:crypto';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { validateServiceLifecycleRequest, validateServiceRoles } from '@gjc-remote/shared/service-lifecycle-envelope';
import { FIRST_INSTALL_MANIFEST } from './service-linux-install-candidate.js';
import { GENERATION_ROOT, FIRST_INSTALL_TARGET, FIRST_INSTALL_KEY, FIRST_INSTALL_CONFIGURATION as configuration } from './service-linux-first-install-scope.js';

export { GENERATION_ROOT, CONTROLLER_ROOT, FIRST_INSTALL_TARGET, FIRST_INSTALL_KEY } from './service-linux-first-install-scope.js';
export const FIRST_INSTALL_ENV = `/etc/gjc-remote/daemon-${FIRST_INSTALL_KEY}.env`;
const offline = `${GENERATION_ROOT}/release`;
const applicationManifestPath = `${offline}/gjc-remote-service-linux-x64.manifest.json`;
const source = Object.freeze({ kind: 'offline', applicationManifestPath, applicationSignaturePath: `${GENERATION_ROOT}/gjc-remote-service-linux-x64.manifest.json.sig`,
  applicationArchivePath: `${offline}/gjc-remote-service-0.4.0-rc.15-linux-x64.tar.gz` });
const expected = Object.freeze({ serviceGeneration: 0, resourceProof: null, applicationSequenceFloor: 0 });
export function installRefusal(code = 'SERVICE_ACCESS_DENIED', writes = 0, ambiguous = false) {
  return Object.assign(new Error('Linux first-install operation refused'), { code, operation: 'install', writes, ambiguous });
}
function check(value) { if (!value) throw installRefusal(); }
function digest(value) { return typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value); }

// The static installation adapter supplies this data only after the administrator
// and launcher have verified the installed copy. A matching request or hash is
// never by itself authority to load a controller or open protected state.
export function bindLinuxFirstInstallRequest(binding, request) {
  check(binding?.schemaVersion === 1 && binding.guest === 'gjc-issue240-first-install' &&
    binding.manifestFingerprint === FIRST_INSTALL_MANIFEST && digest(binding.generation) &&
    digest(binding.environmentSha256) && digest(binding.runtimeSha256) && digest(binding.scopeFingerprint));
  validateServiceRoles(binding.roles, 'linux');
  check(Number.isSafeInteger(binding.peerUid) && binding.peerUid > 0 && binding.peerUid <= 0x7fffffff &&
    !['system', 'daemon', 'management', 'recovery'].some((role) => binding.roles[role].value === `uid:${binding.peerUid}`));
  check(Number.isSafeInteger(binding.managementGid) && binding.managementGid > 0 && binding.managementGid <= 0x7fffffff);
  // No URL credentials, query, fragments, alternative transport or external host.
  check(typeof binding.peerUrl === 'string');
  let url; try { url = new URL(binding.peerUrl); } catch { throw installRefusal(); }
  check(url.protocol === 'ws:' && url.hostname === '127.0.0.1' && Number(url.port) >= 1024 &&
    binding.peerUrl === `ws://127.0.0.1:${url.port}`);
  validateServiceLifecycleRequest('install', request, { platform: 'linux', architecture: 'x64' });
  check(canonicalJsonBytes(request).equals(canonicalJsonBytes({ schemaVersion: 1, target: FIRST_INSTALL_TARGET,
    roles: binding.roles, source, configuration, expected })));
  return Object.freeze({ generation: binding.generation, roles: Object.freeze(Object.fromEntries(Object.entries(binding.roles)
    .map(([role, principal]) => [role, Object.freeze({ kind: principal.kind, value: principal.value })]))),
    managementGid: binding.managementGid, peerUid: binding.peerUid, peerUrl: binding.peerUrl,
    scopeFingerprint: binding.scopeFingerprint, environmentSha256: binding.environmentSha256,
    runtimeSha256: binding.runtimeSha256, target: FIRST_INSTALL_TARGET, serviceKey: FIRST_INSTALL_KEY, source, configuration });
}

// Accept a closed, unambiguous subset of systemd EnvironmentFile syntax. No
// overrides, expansions, continuation, quoting or executable configuration.
// Consume the secret locally: return only the independently supplied digest.
export function verifyFirstInstallEnvironment(bytes, binding) {
  check(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= 4096);
  const actual = createHash('sha256').update(bytes).digest('hex');
  check(actual === binding.environmentSha256);
  const text = bytes.toString('latin1');
  check(text.endsWith('\n') && !/[^\x20-\x7e\n]/.test(text));
  const fields = new Map();
  for (const line of text.slice(0, -1).split('\n')) {
    const eq = line.indexOf('='); check(eq > 0);
    const name = line.slice(0, eq); check(!fields.has(name)); fields.set(name, line.slice(eq + 1));
  }
  check(fields.size === 5 && fields.get('HOST_ID') === binding.target.hostId && fields.get('BOT_WS_URL') === binding.peerUrl &&
    /^[a-zA-Z0-9._-]{1,48}$/.test(fields.get('HOST_LABEL') ?? '') && /^[a-f0-9]{64}$/.test(fields.get('HOST_TOKEN') ?? '') &&
    fields.get('GJC_SHUTDOWN_TIMEOUT_MS') === '15000');
  return actual;
}
