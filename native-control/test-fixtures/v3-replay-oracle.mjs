// Outside the timed operation. Adapted from issue240-scope-qorHeR0T/oracle.mjs.
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { isUtf8 } from 'node:buffer';
import { parseCanonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { validateApplicationDeploymentManifest } from '@gjc-remote/shared/deployment-envelope';

const { closeSync, constants, fstatSync, lstatSync, openSync, readdirSync, readFileSync, readSync, realpathSync } = fs;
const fixture = /^\/tmp\/issue240-v3\.dOLVdnYf\/run-[a-zA-Z0-9]{6}$/;
const archive = '6c4fd377c178a2c474e2196fb6bfe827739dbbe0a383f336441e9678562bed7d';
const fingerprint = '7fcce1e7e07fcd4e06ff2ba74c6cec3990d10431ea65692575f9bdfb4b499b2e';
const flags = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
const bigint = { bigint: true };

function check(condition, reason, path) {
  if (!condition) throw new Error(`oracle: ${reason}: ${JSON.stringify(path)}`);
}

function unchanged(before, after, path) {
  check(before.dev === after.dev && before.ino === after.ino &&
    before.ctimeNs === after.ctimeNs && before.mtimeNs === after.mtimeNs &&
    before.size === after.size && before.mode === after.mode && before.uid === after.uid &&
    before.nlink === after.nlink, 'changed during inspection', path);
}

function mount(fd) {
  const match = /^mnt_id:\s*(\d+)$/m.exec(readFileSync(`/proc/self/fdinfo/${fd}`, 'ascii'));
  check(match, 'mount ID unavailable', fd);
  return match[1];
}

export async function oracle(root) {
  check(process.platform === 'linux' && process.arch === 'x64' && process.getuid() === 1000 && process.geteuid() === 1000,
    'expected UID 1000 on Linux x64', root);
  check(typeof root === 'string' && fixture.test(root) && realpathSync.native(root) === root,
    'unexpected fixture or linked ancestry', root);
  const base = '/tmp/issue240-v3.dOLVdnYf';
  const device = lstatSync(base, bigint).dev;
  let mountId;
  function held(name, directory, mode, visit) {
    const stat = lstatSync(name, bigint);
    check(directory ? stat.isDirectory() : stat.isFile() && stat.nlink === 1n, 'wrong type or link', name);
    check(stat.dev === device && stat.uid === 1000n && Number(stat.mode & 0o7777n) === mode, 'wrong device, owner or mode', name);
    const fd = openSync(name, flags | (directory ? constants.O_DIRECTORY : 0));
    try {
      unchanged(stat, fstatSync(fd, bigint), name);
      const id = mount(fd);
      mountId ??= id;
      check(id === mountId, 'mount change', name);
      const result = visit(fd, stat);
      unchanged(stat, fstatSync(fd, bigint), name);
      unchanged(stat, lstatSync(name, bigint), name);
      return result;
    } finally { closeSync(fd); }
  }
  function descend(path, components, visit) {
    if (!components.length) return visit(path);
    const [[name, mode], ...rest] = components;
    return held(`${path}/${name}`, true, mode, fd => descend(`/proc/self/fd/${fd}`, rest, visit));
  }
  return held(base, true, 0o700, fd => descend(`/proc/self/fd/${fd}`, [[root.slice(base.length + 1), 0o700],
    ['rootfs', 0o755]], inner => {
    const manifest = descend(inner, [['offline', 0o755]], offline => held(
      `${offline}/gjc-remote-service-linux-x64.manifest.json`, false, 0o444, (file, stat) => {
        check(stat.size > 0n && stat.size <= 1048576n, 'manifest size', root);
        return parseCanonicalJsonBytes(readFileSync(file), { maxBytes: 1048576, maxDepth: 32, maxNodes: 100000 });
      }));
    validateApplicationDeploymentManifest(manifest);
    check(manifest.manifestFingerprint === fingerprint && manifest.archive.sha256 === archive, 'wrong release', root);
    return descend(inner, [['opt', 0o755], ['gjc-remote', 0o750], ['releases', 0o750]], releases => {
      const destination = `${releases}/${archive}`;
      return held(destination, true, 0o750, parent => {
        const inventory = held(`/proc/self/fd/${parent}/bundle-files.json`, false, 0o440, (file, stat) => {
          check(stat.size === BigInt(manifest.inventory.byteLength), 'inventory size', root);
          return parseCanonicalJsonBytes(readFileSync(file), { maxBytes: 32 * 1024 * 1024, maxDepth: 16, maxNodes: 600032 });
        });
        validateApplicationDeploymentManifest(manifest, inventory);
        const files = [{ path: 'bundle-files.json', executablePolicy: 'forbidden', size: manifest.inventory.byteLength,
          sha256: manifest.inventory.sha256 }, ...inventory.payloadEntries];
        return inspect(destination, files, device, mountId);
      });
    });
  }));
}

function inspect(root, files, device, mountId) {
  const expected = new Map();
  const directories = new Set(['']);
  for (const file of files) {
    const { path, executablePolicy } = file;
    const parts = path.split('/');
    check(parts.every(part => part && part !== '.' && part !== '..') && !expected.has(path),
      'invalid or duplicate file record', path);
    check(executablePolicy === 'required' || executablePolicy === 'forbidden', 'invalid policy', path);
    expected.set(path, file);
    while (parts.length > 1) {
      parts.pop();
      directories.add(parts.join('/'));
    }
  }
  check(expected.has('bundle-files.json'), 'missing inventory record', root);
  const seen = new Set();
  const tree = createHash('sha256');
  const buffer = Buffer.allocUnsafe(1024 * 1024);
  const totals = { files: 0, dirs: 0, bytes: 0 };

  function visit(name, path) {
    const directory = directories.delete(path);
    const file = expected.get(path);
    check(directory !== Boolean(file), 'unexpected entry or file/directory conflict', path);
    const stat = lstatSync(name, bigint);
    check(directory ? stat.isDirectory() : stat.isFile() && stat.nlink === 1n, 'wrong type or link', path);
    check(stat.dev === device && !seen.has(stat.ino), 'device change or alias', path);
    seen.add(stat.ino);
    const mode = Number(stat.mode & 0o7777n);
    const wanted = directory ? 0o750 : file.executablePolicy === 'required' ? 0o550 : 0o440;
    check(stat.uid === 1000n && mode === wanted, 'wrong owner or mode', path);
    const fd = openSync(name, flags | (directory ? constants.O_DIRECTORY : 0));
    try {
      unchanged(stat, fstatSync(fd, bigint), path);
      check(mount(fd) === mountId, 'mount change', path);
      if (directory) {
        totals.dirs++;
        tree.update(JSON.stringify([path, mode, null]) + '\n');
        const parent = `/proc/self/fd/${fd}`;
        for (const raw of readdirSync(parent, { encoding: 'buffer' }).sort(Buffer.compare)) {
          check(isUtf8(raw), 'invalid UTF-8 child name', path);
          const child = raw.toString();
          visit(`${parent}/${child}`, path ? `${path}/${child}` : child);
        }
      } else {
        check(stat.size === BigInt(file.size), 'size mismatch', path);
        const hash = createHash('sha256');
        let size = 0;
        for (;;) {
          const count = readSync(fd, buffer, 0, buffer.length, null);
          if (!count) break;
          size += count;
          check(size <= file.size, 'file grew', path);
          hash.update(buffer.subarray(0, count));
        }
        const actual = hash.digest('hex');
        check(size === file.size && actual === file.sha256, 'content mismatch', path);
        expected.delete(path);
        totals.files++;
        totals.bytes += size;
        tree.update(JSON.stringify([path, mode, actual]) + '\n');
      }
      unchanged(stat, fstatSync(fd, bigint), path);
      unchanged(stat, lstatSync(name, bigint), path);
    } finally { closeSync(fd); }
  }

  visit(root, '');
  check(!directories.size, 'missing directory', directories.values().next().value);
  check(!expected.size, 'missing file', expected.keys().next().value);
  check(totals.files === 33425 && totals.dirs === 2095 && totals.bytes === 397439586,
    'unexpected trial totals', totals);
  const digest = tree.digest('hex');
  check(digest === '3348766c6b17c3acb4c9dcf47cb66e2107e1aa10b7043f9f439bda2dbfa38996', 'tree digest mismatch', digest);
  return { ...totals, digest };
}
