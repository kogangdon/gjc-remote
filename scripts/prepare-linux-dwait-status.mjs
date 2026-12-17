// Offline test-only materialization for the committed dwait generation. This
// never publishes a copy, signs anything, changes G, or calls the service.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, cpSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalJsonBytes, parseCanonicalJsonBytes } from '../shared/strict-json.js';
import { compareControllerLoadEdges } from '../native-control/src/service-controller-inventory.js';
import { buildControllerInventory } from '../native-control/scripts/build-controller-inventory.mjs';
import { inventoryFirstInstallTree } from './linux-first-install-stage.mjs';
import { firstInstallCopySha256 } from './linux-first-install-copy.mjs';

const generation = '5e2f7dcad31d6b250b175c25f6a258e1488886dfa648ce9dc83419587492559b';
const original = '/opt/gjc-first-install/g003-first-install-v1';
const source = fileURLToPath(new URL('../', import.meta.url));
const src = 'native-control/src';
const fixtures = 'native-control/test-fixtures';
const limits = { maxBytes: 16 << 20, maxNodes: 500000, maxDepth: 32 };
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const stopped = process.argv[3] === 'stopped';
assert.equal(process.argv.length, stopped ? 4 : 3);
const stoppedRoot = '/opt/gjc-stopped-dwait-v1';

function substitute(text, before, after) {
  assert.equal(text.split(before).length, 2);
  return text.replace(before, after);
}

function statusSpecification(spec) {
  const object = path => spec.objects.find(item => item.path === path);
  const dormant = object(`${src}/service-linux-first-installation.js`);
  const adapter = object(`${src}/service-linux-status-installation.js`);
  const execution = object(`${src}/service-linux-status-execution.js`);
  const assertions = spec.loadPathAssertions.filter(({ edge }) => edge.from !== dormant.id);
  assert.equal(assertions.length, spec.loadEdges.length - 1);
  function add(from, path, mechanism, specifier) {
    const to = object(path);
    const edge = { from: from.id, to: to.id, mechanism, specifier };
    const entry = { root: to.root, path, mode: to.root === 'system' ? 'absolute-system' : 'module-relative' };
    assertions.push({ edge, entry, aliases: [] });
  }
  add(execution, adapter.path, 'import', './service-linux-status-installation.js');
  add(execution, `${src}/service-status-native-policy-binding.js`, 'import', './service-status-native-policy-binding.js');
  add(adapter, `${src}/service-linux.js`, 'import', './service-linux.js');
  add(adapter, 'shared/strict-json.js', 'import', '../../shared/strict-json.js');
  add(adapter, 'usr/bin/busctl', 'exec', '/usr/bin/busctl');
  add(adapter, 'native-control/build/Release/service-status-bridge.node', 'require', '../build/Release/service-status-bridge.node');
  assertions.sort((a, b) => compareControllerLoadEdges(a.edge, b.edge));
  return canonicalJsonBytes({ ...spec, loadEdges: assertions.map(a => a.edge), loadPathAssertions: assertions }, limits);
}

assert.equal(process.platform, 'linux');
assert.equal(process.arch, 'x64');
assert.deepEqual([process.getuid(), process.geteuid(), process.getgid(), process.getegid()], [1000, 1000, 1000, 1000]);
assert(process.getgroups().every(gid => gid === 1000));
assert.equal(readFileSync('/etc/machine-id', 'ascii').trim(), '17f3f268abce4e0e9768011b4af3cf90');
assert.equal(realpathSync(original), original);
const raw = readFileSync(`${original}/candidate.json`);
assert.equal(digest(raw), generation);
const candidate = parseCanonicalJsonBytes(raw, limits);
assert.equal(candidate.evidenceProfile, 'linux-package-v2');
assert.equal(candidate.subjects.networkProfile, 'systemd-private');
// The guest upgraded from Ubuntu systemd 255.4-1ubuntu8.17 to .18.
// Keep G's exact path set and modes; bind both new profiles to the separately
// reviewed 34-file reference, never to whatever happens to be installed.
const systemStagingDirectory = process.argv[2];
assert.equal(realpathSync(systemStagingDirectory), systemStagingDirectory);
const reference = await inventoryFirstInstallTree(systemStagingDirectory);
const topology = tree => tree.map(({ path, mode, kind, target }) => ({ path, mode, kind, target }));
assert.deepEqual(topology(reference), topology(candidate.tree.system));
const files = reference.filter(item => item.kind === 'file');
assert.equal(files.length, 34);
const hashes = Object.fromEntries(files.map(({ path, sha256 }) => [path, sha256]));
assert.equal(digest(canonicalJsonBytes(hashes)), '6ecccdf3177200bc29508a35cbfb0744fbef0cfaeceb602fff58f2a18683ee8f');
for (const file of files) assert.equal(digest(readFileSync(`/${file.path}`)), file.sha256);
const aliases = candidate.tree.controller.filter(x => x.kind === 'symlink');
const stage = mkdtempSync(join(process.cwd(), 'status-'));
const controller = join(stage, 'controller');
process.umask(0o022);
cpSync(`${original}/controller`, controller, { recursive: true, verbatimSymlinks: true, force: false, errorOnExist: true });
assert.deepEqual(await inventoryFirstInstallTree(controller, aliases), candidate.tree.controller);
const inputs = new Map();
function replace(path, bytes) {
  const file = join(controller, path);
  assert(lstatSync(file).isFile());
  unlinkSync(file); // Only the fresh, verified private copy.
  writeFileSync(file, bytes, { flag: 'wx', mode: 0o444 });
  inputs.set(path, digest(bytes));
}
for (const module of ['service-entrypoint-runtime', 'service-linux', 'service-linux-first-installation',
  'service-linux-status-execution', 'service-status-session']) {
  const path = `${src}/${module}.js`;
  replace(path, readFileSync(join(source, path)));
}
let adapter = readFileSync(join(source, fixtures, 'service-linux-dwait-status.template.mjs'), 'utf8');
if (stopped) {
  adapter = substitute(adapter, '/opt/gjc-running-dwait-v1', stoppedRoot);
  adapter = substitute(adapter, 'const stopped = false;', 'const stopped = true;');
}
replace(`${src}/service-linux-status-installation.js`, adapter);
const specPath = `${src}/service-status-code-specification.json`;
const specificationBytes = statusSpecification(parseCanonicalJsonBytes(readFileSync(join(controller, specPath)), limits));
replace(specPath, specificationBytes);
const wrapper = `${src}/service-controller-private-inventory.generated.js`;
unlinkSync(join(controller, wrapper));
const { outputPath, inventory } = await buildControllerInventory({ stagingDirectory: controller,
  systemStagingDirectory, specificationBytes });
for (const object of inventory.objects.filter(obj => obj.root === 'system')) {
  assert.equal(object.sha256, hashes[object.path]);
}
assert.deepEqual(await inventoryFirstInstallTree(systemStagingDirectory), reference);
assert.equal(outputPath, join(controller, wrapper));
const inventoryWrapperSha256 = digest(readFileSync(outputPath));
inputs.set(wrapper, inventoryWrapperSha256);
const measured = await inventoryFirstInstallTree(controller, aliases);
assert.equal(measured.length, candidate.tree.controller.length);
for (const [index, item] of measured.entries()) {
  if (inputs.has(item.path)) assert.equal(item.sha256, inputs.get(item.path));
  else assert.deepEqual(item, candidate.tree.controller[index]);
}
const binding = { generation, inventoryWrapperSha256, roles: candidate.subjects.roles, managementGid: 1000, ...candidate.policies };
const record = canonicalJsonBytes(binding);
writeFileSync(join(stage, 'binding.json'), record, { flag: 'wx', mode: 0o444 });
mkdirSync(join(stage, 'bin'), { mode: 0o755 });
const launcher = join(stage, 'bin/gjc-remote-service');
let launcherSource = readFileSync(join(source, fixtures, 'service-linux-status-launch.c'), 'utf8');
if (stopped) launcherSource = substitute(launcherSource, '/opt/gjc-running-dwait-v1', stoppedRoot);
execFileSync('/usr/bin/gcc', ['-std=c17', '-O2', '-Wall', '-Wextra', '-Werror', '-fstack-protector-strong',
  '-Wl,-z,relro,-z,now', '-x', 'c', '-', '-o', launcher],
{ input: launcherSource, env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' } });
chmodSync(launcher, 0o555);
// Do not move G, select a process, create authorization or run this actor.
// Its documents are independently provisioned after fresh running evidence.
let helperSha256 = null;
if (stopped) {
  const name = 'linux-first-install-exact-stop.py';
  let helper = readFileSync(join(source, 'native-control/scripts', name), 'utf8');
  helper = substitute(helper, 'GUEST = "gjc-issue240-first-install"', 'GUEST = "gjc-issue240-dwait"');
  helper = substitute(helper, 'EVIDENCE_ROOT = "/etc/gjc-first-install/g003-first-install-v1"',
    'EVIDENCE_ROOT = "/etc/gjc-stop-dwait-v1"');
  helper = substitute(helper, `HELPER_PATH = G + "/controller/native-control/scripts/${name}"`,
    `HELPER_PATH = "${stoppedRoot}/admin/${name}"`);
  mkdirSync(join(stage, 'admin'), { mode: 0o755 });
  writeFileSync(join(stage, 'admin', name), helper, { flag: 'wx', mode: 0o444 });
  helperSha256 = digest(helper);
}
console.log(JSON.stringify({ stage, generation, binding: digest(record), launcher: digest(readFileSync(launcher)),
  helperSha256, objects: inventory.objects.length, edges: inventory.loadEdges.length, inputs: Object.fromEntries(inputs),
  copy: await firstInstallCopySha256(stage) }, null, 2));
