// Static identifiers only. Neither matching these values nor importing this
// module grants first-install or managed-status authority.
import { serviceKeyForTarget } from '@gjc-remote/shared/service-lifecycle-envelope';
import { FIRST_INSTALL_NETWORK } from './service-linux-first-install-network.js';

export { FIRST_INSTALL_NETWORK };

// First-install test copies only. Do not rewrite the production template or
// let an install request, environment or observed interface select a profile.
export function renderFirstInstallNetworkTemplate(original, profile = FIRST_INSTALL_NETWORK) {
  const text = Buffer.isBuffer(original) ? original.toString('utf8') : '';
  const after = 'After=network-online.target\n';
  const section = '[Service]\n';
  if (!['guest-loopback', 'systemd-private'].includes(profile) ||
      text.split(after).length !== 2 || text.split(section).length !== 2 ||
      /^(?:PrivateNetwork|NetworkNamespacePath|JoinsNamespaceOf|Requisite)=/m.test(text) ||
      !Buffer.from(text).equals(original)) {
    throw Object.assign(new Error('Invalid first-install template'), { code: 'FIRST_INSTALL_TEMPLATE_INVALID' });
  }
  if (profile === 'guest-loopback') return Buffer.from(text.replace(section, `${section}PrivateNetwork=no\n`));
  const peer = 'gjc-first-install-registry.service';
  return Buffer.from(text.replace(after, `After=network-online.target ${peer}\nRequisite=${peer}\nJoinsNamespaceOf=${peer}\n`)
    .replace(section, `${section}PrivateNetwork=yes\n`));
}

export const GENERATION_ROOT = '/opt/gjc-first-install/g003-first-install-v1';
export const CONTROLLER_ROOT = `${GENERATION_ROOT}/controller`;
export const FIRST_INSTALL_TARGET = Object.freeze({ component: 'daemon', hostId: 'gjc-first-install-daemon' });
export const FIRST_INSTALL_KEY = serviceKeyForTarget(FIRST_INSTALL_TARGET);
export const FIRST_INSTALL_CONFIGURATION = Object.freeze({
  runtimePath: `${CONTROLLER_ROOT}/runtime/bin/bun`,
  workingDirectory: '/var/lib/gjc-first-install/work',
  homeDirectory: '/var/lib/gjc-first-install/home',
  logDirectory: '/var/log/gjc-first-install',
});
