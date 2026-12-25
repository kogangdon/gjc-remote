// Hash a deterministic GNU tar stream, without writing an archive or executing
// anything from the copied tree. The caller must own the whole tree.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { lstat, readdir, realpath } from 'node:fs/promises';
import { join } from 'node:path';
import { finished } from 'node:stream/promises';

function mismatch() {
  throw Object.assign(new Error('Invalid first-install copy'), { code: 'FIRST_INSTALL_CANDIDATE_MISMATCH' });
}

/** Nonroot build evidence for a first-install candidate. */
export async function firstInstallCopySha256(root) {
  if (process.platform !== 'linux' || process.getuid() === 0) mismatch();
  return ownedCopySha256(root);
}

/** The same digest for a management copy that root prepares and keeps. */
export async function managementCopySha256(root) {
  if (process.platform !== 'linux' || process.getuid() !== 0) mismatch();
  return ownedCopySha256(root);
}

async function ownedCopySha256(root) {
  if (process.getuid() !== process.geteuid() || process.getgid() !== process.getegid() ||
      await realpath(root) !== root) mismatch();
  const wrapper = await lstat(root);
  if (wrapper.uid !== process.getuid() || (wrapper.mode & 0o7777) !== 0o700 || !wrapper.isDirectory()) mismatch();
  const names = [];
  async function collect(parent) {
    for (const name of await readdir(join(root, parent))) {
      if (names.length >= 210000 || /[\x00-\x20\x7f\ufffd]/.test(name)) mismatch();
      const path = `${parent}/${name}`;
      const stat = await lstat(join(root, path));
      if (stat.uid !== wrapper.uid || (!stat.isSymbolicLink() && (stat.mode & 0o7022)) ||
          (!stat.isDirectory() && ((!stat.isFile() && !stat.isSymbolicLink()) || stat.nlink !== 1))) mismatch();
      names.push(Buffer.from(`${path}\0`));
      if (stat.isDirectory()) await collect(path);
    }
  }
  await collect('.');
  if (!names.length) mismatch();
  const hash = createHash('sha256');
  const tar = spawn('/usr/bin/tar', ['--format=gnu', '--mtime=@0', '--owner=0', '--group=0', '--numeric-owner',
    '--no-recursion', '--null', '--files-from=-', '-cf', '-'], {
    cwd: root, env: { LC_ALL: 'C', TZ: 'UTC', PATH: '/usr/bin:/bin' }, stdio: ['pipe', 'pipe', 'pipe'],
  });
  let diagnostic = false;
  tar.stderr.on('data', () => { diagnostic = true; });
  tar.stdout.on('data', (chunk) => hash.update(chunk));
  const closed = new Promise((resolve, reject) => {
    tar.once('error', reject);
    tar.once('close', resolve);
  });
  const result = Promise.all([closed, finished(tar.stdin), finished(tar.stdout), finished(tar.stderr)]);
  tar.stdin.end(Buffer.concat(names.sort(Buffer.compare)));
  const [code] = await result;
  if (code !== 0 || diagnostic) mismatch();
  return hash.digest('hex');
}
