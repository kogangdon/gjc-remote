import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import * as source from '../src/service-linux-successor-source.js';

const { inspectLinuxSuccessorSource } = source;
const refused = { code: 'SERVICE_SCOPE_MISMATCH', writes: 0, ambiguous: false };

test('successor source exposes only the fixed generation reader; no selector or trust injection', async () => {
  assert.deepEqual(Object.keys(source), ['inspectLinuxSuccessorSource']);
  let accessed = false;
  const options = {
    get aborted() { accessed = true; },
    get applicationTrustBytes() { accessed = true; },
    valueOf() { accessed = true; },
    throwIfAborted() { accessed = true; },
  };
  for (const invalid of [undefined, null, true, 0, -1, 1.5, 3, '1', 2n, options]) {
    await assert.rejects(inspectLinuxSuccessorSource(invalid), refused);
  }
  await assert.rejects(inspectLinuxSuccessorSource(1, options), refused);
  await assert.rejects(inspectLinuxSuccessorSource(2, undefined, options), refused);
  assert.equal(accessed, false);
});

test('cancellation is sanitized and does not require a supported host or a provisioned source', async () => {
  for (const generation of [1, 2]) {
    const reason = new Error('private diagnostic');
    const signal = AbortSignal.abort(reason);
    Object.defineProperty(signal, 'aborted', { value: false });
    await assert.rejects(inspectLinuxSuccessorSource(generation, signal), (error) => {
      assert.equal(error.code, 'SERVICE_ABORTED');
      assert.equal(error.writes, 0);
      assert.equal(error.ambiguous, false);
      assert.equal(error.cause, undefined);
      assert.doesNotMatch(error.message, /private diagnostic/);
      return true;
    });
  }
});

// Run with isolated builtin bindings, never the host's /opt or a substitute
// trust root. The final case reaches the real pinned verifier with invalid JSON.
async function isolated(moduleURL) {
  const { default: assert } = await import('node:assert/strict');
  const { default: fs, constants } = await import('node:fs');
  const { syncBuiltinESMExports } = await import('node:module');
  const manifest = 'gjc-remote-service-linux-x64.manifest.json';
  const signature = `${manifest}.sig`;
  let generation;
  let scenario;
  const opened = [];
  const closed = [];
  const reads = [];
  const paths = new Map();
  const descriptors = new Map();
  function resolve(path) {
    return path.replace(/^\/proc\/self\/fd\/(\d+)/, (_, fd) => descriptors.get(Number(fd))).replace(/^\/\//, '/');
  }
  fs.promises.lstat = async (path) => {
    const absolute = resolve(path);
    const directory = !absolute.endsWith(manifest) && !absolute.endsWith(signature);
    if (!paths.has(absolute)) paths.set(absolute, BigInt(paths.size + 1));
    return {
      dev: 1n, ino: paths.get(absolute), nlink: scenario === 'hardlink' && !directory ? 2n : 1n,
      size: 1n, uid: scenario === 'owner' && absolute === '/opt' ? 1000n : 0n, gid: 0n,
      mode: scenario === 'writable' ? 0o775n : directory ? 0o755n : 0o644n, ctimeNs: 1n, mtimeNs: 1n,
      isDirectory: () => directory && !(scenario === 'symlink' && absolute === '/opt'), isFile: () => !directory,
    };
  };
  fs.promises.open = async (path, flags) => {
    const absolute = resolve(path);
    const before = await fs.promises.lstat(path);
    const fd = 100 + opened.length;
    descriptors.set(fd, absolute);
    opened.push({ absolute, flags, directory: before.isDirectory() });
    return {
      fd,
      async stat() { return scenario === 'replaced' ? { ...before, ino: 200n } : before; },
      async read(buffer, offset, length, position) {
        reads.push([absolute, position]);
        buffer[offset] = 123;
        return { bytesRead: position === 0 || scenario === 'extra-byte' ? 1 : 0 };
      },
      async close() {
        closed.push(absolute);
        if (scenario === 'close' && absolute.endsWith(manifest)) throw new Error('private close diagnostic');
      },
    };
  };
  fs.promises.opendir = async (path) => {
    const archive = `gjc-remote-service-0.4.0-rc.${14 + generation}-linux-x64.tar.gz`;
    if (resolve(path) !== `/opt/gjc-successor/sources/${generation}`) throw new Error('wrong source');
    const names = [signature, archive, manifest, ...(scenario === 'extra' ? ['fourth'] : [])];
    let index = 0;
    return {
      async read() { return index === names.length ? null : { name: names[index++] }; },
      async close() {
        if (scenario === 'listing-close') throw new Error('private listing close diagnostic');
      },
    };
  };
  syncBuiltinESMExports();
  const { inspectLinuxSuccessorSource } = await import(moduleURL);
  assert.equal(opened.length, 0);
  assert.equal(paths.size, 0);
  for (const [name, count] of [['writable', 0], ['owner', 1], ['symlink', 1], ['replaced', 1], ['extra', 5],
    ['listing-close', 5], ['hardlink', 5], ['extra-byte', 7], ['close', 7], ['invalid-json', 7]]) {
    scenario = name;
    generation = name === 'invalid-json' ? 2 : 1;
    opened.length = closed.length = reads.length = 0;
    await assert.rejects(inspectLinuxSuccessorSource(generation), (error) => {
      assert.equal(error.code, name.endsWith('close') ? 'SERVICE_IO_FAILED' : 'SERVICE_SCOPE_MISMATCH');
      assert.equal(error.ambiguous, name.endsWith('close'));
      assert.equal(error.writes, 0);
      assert.doesNotMatch(error.message, /private|\/opt/);
      return true;
    });
    assert.equal(opened.length, count, name);
    assert.deepEqual(closed, opened.map(({ absolute }) => absolute).reverse());
    for (const { flags, directory } of opened) {
      assert.equal(flags, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK |
        (directory ? constants.O_DIRECTORY : 0));
    }
    if (count === 7) {
      assert.deepEqual(reads.map(([, position]) => position), name === 'extra-byte' ? [0, 1] : [0, 1, 0, 1]);
    }
  }
}

test('isolated Linux source walk refuses unsafe ancestry, bad listing, inode drift, trailing data and uncertain close', {
  skip: process.platform !== 'linux' || process.arch !== 'x64',
}, () => {
  const moduleURL = new URL('../src/service-linux-successor-source.js', import.meta.url);
  const body = `await (${isolated.toString()})(${JSON.stringify(moduleURL.href)});`;
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', body], { encoding: 'utf8', timeout: 20_000 });
  assert.ifError(child.error);
  assert.equal(child.status, 0, child.stderr);
});
