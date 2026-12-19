import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import test from 'node:test';
import * as source from '../src/service-linux-successor-source.js';

const { inspectLinuxSuccessorSource, openLinuxSuccessorSource } = source;
const refused = { code: 'SERVICE_SCOPE_MISMATCH', writes: 0, ambiguous: false };

test('successor source exposes only the fixed generation reader; no selector or trust injection', async () => {
  assert.deepEqual(Object.keys(source), ['inspectLinuxSuccessorSource', 'openLinuxSuccessorSource']);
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
  for (const invalid of [undefined, null, true, 0, -1, 1.5, 3, '1', 2n, options]) {
    await assert.rejects(openLinuxSuccessorSource(invalid), refused);
  }
  await assert.rejects(openLinuxSuccessorSource(1, options), refused);
  await assert.rejects(openLinuxSuccessorSource(2, undefined, options), refused);
  assert.equal(accessed, false);
});

test('cancellation is sanitized and does not require a supported host or a provisioned source', async () => {
  for (const generation of [1, 2]) {
    for (const entry of [inspectLinuxSuccessorSource, openLinuxSuccessorSource]) {
      const reason = new Error('private diagnostic');
      const signal = AbortSignal.abort(reason);
      Object.defineProperty(signal, 'aborted', { value: false });
      await assert.rejects(entry(generation, signal), (error) => {
        assert.equal(error.code, 'SERVICE_ABORTED');
        assert.equal(error.writes, 0);
        assert.equal(error.ambiguous, false);
        assert.equal(error.cause, undefined);
        assert.doesNotMatch(error.message, /private diagnostic/);
        return true;
      });
    }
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

// The retained signed bundles are root-owned files under /opt/gjc-successor/sources. Without them
// the case below is skipped, never faked. The child process wraps only the file-handle layer to
// count opens and closes and to inject faults; every verifier check runs for real. Root, systemd
// and /opt/gjc-remote are out of reach in the guest and are not exercised.
const bundles = [1, 2].map((generation) =>
  `/opt/gjc-successor/sources/${generation}/gjc-remote-service-linux-x64.manifest.json`);

async function retained(moduleURL) {
  const { default: assert } = await import('node:assert/strict');
  const { createHash } = await import('node:crypto');
  const { default: fs } = await import('node:fs');
  const { syncBuiltinESMExports } = await import('node:module');
  const real = fs.promises.open;
  const log = { opened: [], closed: [] };
  const faults = { closeFail: null, drift: false };
  fs.promises.open = async (path, flags) => {
    const handle = await real(path, flags);
    const name = path.split('/').at(-1);
    const entry = { name, fd: handle.fd };
    log.opened.push(entry);
    return {
      get fd() { return handle.fd; },
      async stat(options) {
        const stats = await handle.stat(options);
        return faults.drift && name.endsWith('.tar.gz') ? { ...stats, ino: stats.ino + 1n } : stats;
      },
      read: (...args) => handle.read(...args),
      async close() {
        log.closed.push(entry);
        await handle.close();
        if (faults.closeFail === name) throw new Error('private close diagnostic');
      },
    };
  };
  syncBuiltinESMExports();
  const { inspectLinuxSuccessorSource, openLinuxSuccessorSource } = await import(moduleURL);
  const refusedWith = (code, ambiguous = false) => (error) => {
    assert.equal(error.code, code);
    assert.equal(error.writes, 0);
    assert.equal(error.ambiguous, ambiguous);
    assert.equal(error.cause, undefined);
    assert.doesNotMatch(error.message, /private|\/opt/);
    return true;
  };
  const mismatch = refusedWith('SERVICE_SCOPE_MISMATCH');
  const reset = () => { log.opened.length = 0; log.closed.length = 0; faults.closeFail = null; faults.drift = false; };
  const closedOnce = () => {
    assert.ok(log.opened.length > 0);
    assert.deepEqual(log.closed, [...log.opened].reverse());
  };
  const drain = async (chunks) => { for await (const part of chunks) void part; };
  const complete = async (entry, chunks) => drain(chunks);

  const baseline = await inspectLinuxSuccessorSource(1);
  closedOnce();

  // Complete delivery, once, in inventory order, with bytes matching every entry.
  reset();
  let session = await openLinuxSuccessorSource(1);
  assert.ok(Object.isFrozen(session) && Object.isFrozen(session.candidate));
  assert.deepEqual(Object.keys(session), ['candidate', 'consume', 'close']);
  assert.deepEqual(session.candidate, baseline);
  assert.equal(log.closed.length, 0, 'objects stay open until close');
  const seen = [];
  await session.consume(async (entry, chunks) => {
    assert.ok(Object.isFrozen(entry));
    assert.deepEqual(Object.keys(entry).sort(), ['executablePolicy', 'path', 'sha256', 'size']);
    const hash = createHash('sha256');
    let size = 0;
    for await (const part of chunks) {
      assert.ok(Buffer.isBuffer(part));
      hash.update(part);
      size += part.length;
    }
    assert.equal(size, entry.size);
    assert.equal(hash.digest('hex'), entry.sha256);
    seen.push(entry);
  });
  assert.deepEqual(seen, baseline.inspection.files);
  assert.equal(seen.length, baseline.inspection.files.length);
  assert.equal(log.closed.length, 0, 'objects stay open after consume');
  await assert.rejects(session.consume(complete), mismatch);
  await session.close();
  closedOnce();
  await assert.rejects(session.close(), mismatch);
  await assert.rejects(session.consume(complete), mismatch);
  closedOnce();

  // Every failed consume leaves the session unusable but closable, each object closed once.
  const failures = {
    'short read': async (entry, chunks) => {
      if (entry.size < 2) return drain(chunks);
      for await (const part of chunks) { void part; break; }
    },
    'ignored body': async (entry, chunks) => { if (entry.size >= 2) return; await drain(chunks); },
    'throwing onFile': async () => { throw new Error('private onFile diagnostic'); },
    'not a function': 'nope',
  };
  for (const [name, onFile] of Object.entries(failures)) {
    reset();
    session = await openLinuxSuccessorSource(1);
    await assert.rejects(session.consume(onFile), mismatch, name);
    await assert.rejects(session.consume(complete), mismatch, name);
    assert.equal(log.closed.length, 0, name);
    await session.close();
    closedOnce();
  }

  // close() cannot pull the retained objects out from under a running consume.
  reset();
  session = await openLinuxSuccessorSource(1);
  await session.consume(async (entry, chunks) => {
    await drain(chunks);
    if (entry.path === seen[0].path) {
      await assert.rejects(session.close(), mismatch);
      assert.equal(log.closed.length, 0);
    }
  });
  await session.close();
  closedOnce();

  // Cancellation during consume is sanitized; the session is still closed afterwards.
  reset();
  const controller = new AbortController();
  session = await openLinuxSuccessorSource(1, controller.signal);
  await assert.rejects(session.consume(async (entry, chunks) => {
    controller.abort(new Error('private abort diagnostic'));
    await drain(chunks);
  }), refusedWith('SERVICE_ABORTED'));
  await session.close();
  closedOnce();

  // The retained objects are checked again after the last byte.
  reset();
  session = await openLinuxSuccessorSource(1);
  await assert.rejects(session.consume(async (entry, chunks) => {
    await drain(chunks);
    if (entry.path === seen.at(-1).path) faults.drift = true;
  }), mismatch);
  await session.close();
  closedOnce();

  // A failing close is ambiguous, still closes every object once, and ends the session.
  for (const name of ['gjc-remote-service-0.4.0-rc.15-linux-x64.tar.gz', 'gjc-remote-service-linux-x64.manifest.json', '1']) {
    reset();
    session = await openLinuxSuccessorSource(1);
    faults.closeFail = name;
    await assert.rejects(session.close(), refusedWith('SERVICE_IO_FAILED', true), name);
    closedOnce();
    await assert.rejects(session.close(), mismatch);
    await assert.rejects(session.consume(complete), mismatch);
    closedOnce();
  }

  // A failed verification closes everything it opened; a failing close there is ambiguous.
  reset();
  faults.drift = true;
  await assert.rejects(openLinuxSuccessorSource(1), mismatch);
  closedOnce();
  reset();
  faults.drift = true;
  faults.closeFail = 'gjc-remote-service-linux-x64.manifest.json.sig';
  await assert.rejects(openLinuxSuccessorSource(1), refusedWith('SERVICE_IO_FAILED', true));
  closedOnce();

  // Closing without consuming is allowed, and generation 2 verifies too.
  reset();
  session = await openLinuxSuccessorSource(2);
  assert.equal(session.candidate.manifest.releaseSequence, 16);
  await session.close();
  closedOnce();
}

test('retained signed source delivers every file once, in order, and closes each retained object exactly once', {
  skip: process.platform !== 'linux' || process.arch !== 'x64' || !bundles.every((path) => existsSync(path)),
  timeout: 400_000,
}, () => {
  const moduleURL = new URL('../src/service-linux-successor-source.js', import.meta.url);
  const body = `await (${retained.toString()})(${JSON.stringify(moduleURL.href)});`;
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', body], { encoding: 'utf8', timeout: 390_000 });
  assert.ifError(child.error);
  assert.equal(child.status, 0, child.stderr);
});
