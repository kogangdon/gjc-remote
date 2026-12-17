// One fresh UID-1000 process per trial. Import the product graph only after
// setupReplay: ESM caches dependencies even after hook deregistration.
import * as fs from 'node:fs';
import { registerHooks } from 'node:module';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

export const constants = fs.constants;
const fileFlags = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
const dirFlags = fileFlags | constants.O_DIRECTORY;
const big = { bigint: true };
const read = promisify(fs.read);
const base = '/tmp/issue240-v3.dOLVdnYf';
const repository = fileURLToPath(new URL('../', import.meta.url));
const trust = new Set([`${repository}release-keys/trusted.json`, `${repository}deployment-keys/application-trusted.json`]);
const generation = '/opt/gjc-first-install/g003-first-install-v1';
const manifest = 'gjc-remote-service-linux-x64.manifest.json';
const archive = 'gjc-remote-service-0.4.0-rc.15-linux-x64.tar.gz';
const sources = new Set([`/offline/${manifest}`, `/offline/${manifest}.sig`, `/offline/${archive}`,
  `${generation}/release/${manifest}`, `${generation}/${manifest}.sig`, `${generation}/release/${archive}`]);
const groups = new Map([[0, 0], [1000, 1000], [999, 989], [997, 988], [995, 987]]);
const product = (name) => new URL(`../src/${name}.js`, import.meta.url).href;
const publication = product('service-linux-publication-protection');
const redirects = new Map([
  [publication, ['node:fs']],
  [product('deployment-provenance'), ['node:fs']],
  [product('native-provenance'), ['node:fs']],
  [product('service-linux-install-candidate'), ['node:fs', 'node:fs/promises']],
  [product('service-compatibility'), ['node:child_process']],
]);
let trial;

function check(ok) {
  if (!ok) throw new Error('Replay OS boundary refused');
}
function physical() {
  check(process.platform === 'linux' && process.arch === 'x64' && process.getuid() === 1000 && process.geteuid() === 1000);
}
function logicalUid() {
  physical();
  check(trial && !trial.closed);
  return 0;
}
export const installer = Object.freeze({ platform: process.platform, getuid: logicalUid, geteuid: logicalUid });

function child(fd, name) {
  check(typeof name === 'string' && /^[A-Za-z0-9_.-]+$/.test(name) && name !== '.' && name !== '..');
  return `/proc/self/fd/${fd}/${name}`;
}
function same(left, right) {
  check(left.dev === right.dev && left.ino === right.ino && left.mode === right.mode &&
    left.uid === right.uid && left.gid === right.gid && left.nlink > 0n);
}

// Ancestors remain open for the full lifetime of a product descriptor.
// Only a genuinely absent final name may surface as ENOENT to the guard.
function measure(item) {
  physical();
  const stat = fs.fstatSync(item.fd, big);
  try { same(stat, fs.lstatSync(item.path, big)); }
  catch (cause) { throw new Error('Replay name changed', { cause }); }
  if (item.initial) same(stat, item.initial);
  else item.initial = { ...stat };
  check(item.directory ? stat.isDirectory() : stat.isFile() && stat.nlink === 1n);
  if (item.domain === 'outer') check(stat.uid === 1000n && (stat.mode & 0o7777n) === 0o700n);
  if (item.domain === 'fixture') {
    check(stat.uid === 1000n);
    // Native observer also checks statx mount identity and inode lifetime.
    const observed = trial.observer.owner(item.fd);
    const uid = process.env.REPLAY_CASE === 'swapped-owner' && observed === 0 ? 1000 : observed;
    check(groups.has(uid) && (item.uid === undefined || uid === item.uid));
    item.uid = uid;
    stat.uid = BigInt(uid);
    stat.gid = BigInt(groups.get(uid));
  }
  return stat;
}
function retain(chain, path, directory, domain = 'fixture') {
  const fd = fs.openSync(path, directory ? dirFlags : fileFlags);
  const item = { fd, path, directory, domain };
  chain.push(item);
  measure(item);
  return item;
}
function release(chain) {
  let failure;
  while (chain.length) {
    try { fs.closeSync(chain.pop().fd); } catch (error) { failure = error; }
  }
  if (failure) throw failure;
}
function validate(chain) {
  let stat;
  for (const item of chain) stat = measure(item);
  return stat;
}
function active() {
  physical();
  check(trial && !trial.closed);
  validate(trial.anchors);
  return trial;
}
function held(fd) {
  const { handles } = active();
  const item = handles.get(fd);
  check(item);
  for (let parent = item.parent; parent; parent = parent.parent) {
    check(handles.get(parent.fd) === parent);
    validate(parent.chain);
  }
  validate(item.chain);
  return item;
}
function locate(path, chain) {
  const state = active();
  check(typeof path === 'string');
  if (trust.has(path)) {
    const [folder, name] = path.slice(repository.length).split('/');
    const dir = retain(chain, child(state.repository.fd, folder), true, 'trust');
    return { path: child(dir.fd, name), domain: 'trust' };
  }
  const relative = /^\/proc\/self\/fd\/([1-9][0-9]*)\/([^/]+)$/.exec(path);
  if (relative) {
    const parent = held(Number(relative[1]));
    check(parent.directory && parent.domain === 'fixture');
    const logical = `${parent.logical === '/' ? '' : parent.logical}/${relative[2]}`;
    check(logical === '/opt' || logical.startsWith('/opt/'));
    return { path: child(parent.fd, relative[2]), logical, parent };
  }
  if (path === '/') return { path: child(state.outer.fd, 'rootfs'), logical: '/' };
  check(sources.has(path) || /^\/(?:etc|var|opt)(?:\/|$)/.test(path));
  const parts = path.slice(1).split('/');
  const name = parts.pop();
  let dir = state.root;
  for (const part of parts) dir = retain(chain, child(dir.fd, part), true);
  return { path: child(dir.fd, name), logical: path };
}

export function openSync(path, flags) {
  check(flags === fileFlags || flags === dirFlags);
  const chain = [];
  try {
    const target = locate(path, chain);
    const leaf = retain(chain, target.path, flags === dirFlags, target.domain);
    if (path === '/') same(leaf.initial, trial.root.initial);
    validate(chain);
    trial.handles.set(leaf.fd, { ...leaf, ...target, chain });
    return leaf.fd;
  } catch (error) {
    release(chain);
    throw error;
  }
}
export function closeSync(fd) {
  const item = trial.handles.get(fd);
  check(item);
  trial.handles.delete(fd);
  release(item.chain);
}
export function fstatSync(fd, options) {
  check(options?.bigint === true);
  return measure(held(fd).chain.at(-1));
}
export function readSync(fd, ...args) {
  check(!held(fd).directory);
  return fs.readSync(fd, ...args);
}
export function lstatSync(path, options) {
  check(options?.bigint === true);
  if (path === '/proc/1/root/opt') return measure(active().managerOpt);
  const chain = [];
  try {
    const target = locate(path, chain);
    const named = fs.lstatSync(target.path, big);
    check(named.isFile() || named.isDirectory());
    const leaf = retain(chain, target.path, named.isDirectory(), target.domain);
    same(named, leaf.initial);
    return validate(chain);
  } finally { release(chain); }
}
export function statSync(path, options) {
  check(options?.bigint === true);
  const view = active().views.get(path);
  check(view);
  if (process.env.REPLAY_CASE === 'manager-view' && path === '/proc/1/root') return measure(trial.managerOpt);
  return measure(view);
}

// Keep real positional asynchronous reads and one descriptor for both passes.
export async function open(path, flags) {
  check(sources.has(path) && path.endsWith(`/${archive}`) && flags === fileFlags);
  const fd = openSync(path, flags);
  const item = trial.handles.get(fd);
  return Object.freeze({
    async read(...args) {
      check(held(fd) === item);
      const result = await read(fd, ...args);
      if (process.env.REPLAY_CASE === 'second-pass' && trial.eof === 1 && args[3] === 0) {
        // Change only the accepted gzip XFL marker, not payload or CRC.
        args[0][8] = args[0][8] === 2 ? 0 : 2;
      }
      if (result.bytesRead === 0) trial.eof++;
      return result;
    },
    async stat(options) {
      check(trial.handles.get(fd) === item);
      const stat = fstatSync(fd, options);
      if (process.env.REPLAY_CASE === 'source-drift' && trial.eof === 1 && trial.checked) stat.ctimeNs++;
      if (trial.eof === 1) trial.checked = true;
      return stat;
    },
    async close() {
      check(trial.handles.get(fd) === item);
      closeSync(fd);
      trial.retired++;
      if (process.env.REPLAY_CASE === 'source-close') throw new Error('injected source close uncertainty');
    },
  });
}

export function execFileSync(command, args, options) {
  check(command === '/usr/bin/getent' && args.length === 2 && args[0] === 'passwd' &&
    /^[0-9]+$/.test(args[1]) && options.encoding === 'utf8' && options.maxBuffer === 4096);
  const fd = openSync('/etc/passwd', fileFlags);
  try {
    const before = fstatSync(fd, big);
    check(before.uid === 0n && before.size > 0n && before.size <= 4096n);
    const bytes = Buffer.alloc(Number(before.size) + 1);
    let length = 0;
    while (length < bytes.length) {
      const count = readSync(fd, bytes, length, bytes.length - length, null);
      if (!count) break;
      length += count;
    }
    const after = fstatSync(fd, big);
    check(BigInt(length) === before.size && before.size === after.size && before.ctimeNs === after.ctimeNs &&
      before.mtimeNs === after.mtimeNs && bytes[length - 1] === 10);
    const rows = bytes.toString('utf8', 0, length - 1).split('\n').filter((line) => line.split(':')[2] === args[1]);
    check(rows.length === 1);
    const fields = rows[0].split(':');
    check(fields.length === 7 && groups.has(Number(args[1])) && String(groups.get(Number(args[1]))) === fields[3]);
    return `${rows[0]}\n`;
  } finally { closeSync(fd); }
}

export async function setupReplay(root, observer) {
  physical();
  check(!trial && typeof observer?.owner === 'function' && typeof root === 'string' && root.startsWith(`${base}/`));
  const anchors = [];
  trial = { observer, anchors, handles: new Map(), views: new Map(), closed: false, eof: 0, retired: 0 };
  try {
    const parent = retain(anchors, base, true, 'outer');
    trial.outer = retain(anchors, child(parent.fd, root.slice(base.length + 1)), true, 'outer');
    const inner = () => retain(anchors, child(trial.outer.fd, 'rootfs'), true);
    trial.root = inner();
    const manager = inner();
    trial.managerOpt = retain(anchors, child(manager.fd, 'opt'), true);
    trial.views.set('/proc/1/root', manager);
    trial.views.set('/proc/self/ns/mnt', inner());
    trial.views.set('/proc/1/ns/mnt', inner());
    trial.repository = retain(anchors, repository.slice(0, -1), true, 'trust');
    const hooks = registerHooks({
      resolve(specifier, context, next) {
        if (redirects.get(context.parentURL)?.includes(specifier)) {
          return { url: import.meta.url, format: 'module', shortCircuit: true };
        }
        return next(specifier, context);
      },
      load(url, context, next) {
        const result = next(url, context);
        if (url !== publication) return result;
        check(result.format === 'module' && result.source != null);
        // Lexically shadow only this guard's implicit process binding.
        const source = Buffer.from(result.source).toString('utf8');
        return { ...result, source: `import { installer as process } from ${JSON.stringify(import.meta.url)};\n${source}` };
      },
    });
    return Object.freeze({ source: () => ({ eof: trial.eof, retired: trial.retired }), close() {
      check(!trial.closed);
      trial.closed = true;
      const leaked = trial.handles.size;
      for (const item of trial.handles.values()) anchors.push(...item.chain);
      trial.handles.clear();
      try { hooks.deregister(); } finally { release(anchors); }
      check(!leaked);
    } });
  } catch (error) {
    trial.closed = true;
    release(anchors);
    throw error;
  }
}
