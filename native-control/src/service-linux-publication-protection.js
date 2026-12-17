// Private, post-admission Linux path checks. The native store creates the
// protected namespace and verifies its exact ACLs and witnesses. This guard
// never creates, adopts, repairs or grants authority over a path.
import { constants, openSync, closeSync, fstatSync, lstatSync, statSync } from 'node:fs';
import { FIRST_INSTALL_ARCHIVE } from './service-linux-install-candidate.js';

const flags = constants.O_DIRECTORY | constants.O_NOFOLLOW | constants.O_NONBLOCK | constants.O_RDONLY;
const statOptions = { bigint: true };
const freshNames = ['gjc-remote', '.gjc-service-opt-container.v1', '.gjc-service-opt-gjc-remote.pending'];

function deny(reason) {
  throw Object.assign(new Error('Linux publication protection unavailable'), {
    operation: 'verify_linux_publication_protection', code: 'SERVICE_PENDING', reason, writes: 0, ambiguous: false,
  });
}

function sameDirectory(left, right) {
  return left.dev === right.dev && left.ino === right.ino && left.mode === right.mode &&
    left.uid === right.uid && left.gid === right.gid;
}

// The POSIX group mode bits include the effective mask for named ACL entries.
// Do not require an empty /opt, a particular filesystem or a separate mount.
function directory(stat) {
  if (!stat.isDirectory() || stat.uid !== 0n || (stat.mode & 0o7022n) !== 0n) deny('unsafe-directory');
  return stat;
}

function absent(parent, name) {
  try { lstatSync(`/proc/self/fd/${parent}/${name}`, statOptions); }
  catch (error) { if (error.code === 'ENOENT') return; throw error; }
  deny('existing-installation');
}

function checkManagerView(root, opt) {
  const namespace = statSync('/proc/self/ns/mnt', statOptions);
  if (!sameDirectory(namespace, statSync('/proc/1/ns/mnt', statOptions)) ||
      !sameDirectory(root, statSync('/proc/1/root', statOptions)) ||
      !sameDirectory(opt, lstatSync('/proc/1/root/opt', statOptions))) deny('manager-path-mismatch');
  return namespace;
}

function observe(first, published) {
  const held = [];
  const open = (path) => {
    const fd = openSync(path, flags);
    const item = { fd, path };
    held.push(item);
    item.stat = directory(fstatSync(fd, statOptions));
    return item;
  };
  try {
    if (process.platform !== 'linux' || process.getuid() !== 0 || process.geteuid() !== 0) deny('installer-identity');
    const root = open('/');
    const opt = open(`/proc/self/fd/${root.fd}/opt`);
    const namespace = checkManagerView(root.stat, opt.stat);
    if (first) {
      for (const name of freshNames) absent(opt.fd, name);
    } else {
      let parent = opt;
      for (const name of ['gjc-remote', 'releases', FIRST_INSTALL_ARCHIVE]) {
        const path = `/proc/self/fd/${parent.fd}/${name}`;
        if (!published) {
          if (name === FIRST_INSTALL_ARCHIVE) { absent(parent.fd, name); break; }
          try { lstatSync(path, statOptions); }
          catch (error) { if (error.code === 'ENOENT') break; throw error; }
        }
        parent = open(path);
      }
    }
    for (const { fd, path, stat } of held) {
      if (!sameDirectory(stat, fstatSync(fd, statOptions)) || !sameDirectory(stat, lstatSync(path, statOptions))) {
        deny('directory-substitution');
      }
    }
    if (!sameDirectory(namespace, checkManagerView(root.stat, opt.stat))) deny('manager-path-mismatch');
    return [namespace, ...held.map(({ stat }) => stat)];
  } finally {
    let failed = false;
    for (const { fd } of held.reverse()) {
      try { closeSync(fd); } catch { failed = true; }
    }
    if (failed) throw Object.assign(new Error('Directory close failed'), {
      code: 'SERVICE_IO_FAILED', operation: 'verify_linux_publication_protection', writes: 0, ambiguous: true,
    });
  }
}

// The SDK verifier independently correlates the observed release with the
// signed tree, hashes and locations. Guard every scan on both sides and pin
// the path prefix as it grows; it must never disappear or change identity.
export function createFirstInstallPublicationGuardInternal() {
  if (arguments.length) deny('unexpected-handoff');
  let baseline = null;
  let published = false;
  let retired = false;
  function check(first, next) {
    if (retired || first !== (baseline === null)) deny('invalid-phase');
    try {
      const current = observe(first, next);
      if (baseline && (current.length < baseline.length || baseline.some((stat, i) => !sameDirectory(stat, current[i])))) {
        deny('directory-substitution');
      }
      baseline = current;
      published = next;
      return Object.freeze({ writes: 0 });
    } catch (error) {
      retired = true;
      if (error?.operation === 'verify_linux_publication_protection') throw error;
      deny('directory-evidence-unavailable');
    }
  }
  return Object.freeze({
    verifyPrerequisite() { return check(true, false); },
    verifyPublished() { return check(false, true); },
    revalidate() { return check(false, published); },
  });
}
