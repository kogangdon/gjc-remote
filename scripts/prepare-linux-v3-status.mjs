// Build two independent test-only readers against an externally reviewed V3
// installation. This nonroot tool has no publication, stop or service API.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, cpSync, lstatSync, mkdtempSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalJsonBytes, parseCanonicalJsonBytes } from '../shared/strict-json.js';
import { validateServiceTransaction } from '../shared/service-lifecycle-envelope.js';
import { compareControllerLoadEdges } from '../native-control/src/service-controller-inventory.js';
import { buildControllerInventory } from '../native-control/scripts/build-controller-inventory.mjs';
import { inspectFirstInstallCandidate, inventoryFirstInstallTree } from './linux-first-install-stage.mjs';
import { firstInstallCopySha256 } from './linux-first-install-copy.mjs';

const limits = { maxBytes: 16 << 20, maxNodes: 500000, maxDepth: 32 };
const source = fileURLToPath(new URL('../', import.meta.url));
const src = 'native-control/src';
const slot = `${src}/service-linux-status-installation.js`;
const fixture = 'native-control/test-fixtures';
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const read = path => parseCanonicalJsonBytes(readFileSync(path), limits);

export function statusPins(candidate, reviewed, tx, state) {
  assert.deepEqual(Object.keys(reviewed).sort(), ['assertTime', 'boot', 'conditionTime', 'copySha256', 'generation',
    'head', 'invocation', 'machine', 'manifest', 'pid', 'platformResource', 'resource', 'sourceCommit']);
  assert(['running', 'stopped'].includes(state));
  assert.equal(candidate.schemaVersion, 1);
  assert.equal(candidate.evidenceProfile, 'linux-package-v3');
  assert.equal(candidate.subjects.networkProfile, 'systemd-private');
  assert.equal(candidate.commitmentSha256, reviewed.generation);
  assert.equal(candidate.copySha256, reviewed.copySha256);
  assert.equal(candidate.sourceCommit, reviewed.sourceCommit);
  for (const field of ['machine', 'invocation']) assert.match(reviewed[field], /^(?!0{32}$)[a-f0-9]{32}$/);
  assert.match(reviewed.boot, /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/);
  for (const key of ['conditionTime', 'assertTime', 'pid']) assert(Number.isSafeInteger(reviewed[key]) && reviewed[key] > 0);
  assert(reviewed.pid > 1 && reviewed.pid <= 0x7fffffff);
  validateServiceTransaction(tx);
  assert.equal(tx.schemaVersion, 3);
  assert.equal(tx.evidenceProfile, candidate.evidenceProfile);
  assert.equal(tx.serviceKey, candidate.subjects.serviceKey);
  assert.equal(tx.operation, 'install');
  assert.equal(tx.serviceGeneration, 1);
  assert.equal(tx.phase, 'committed');
  assert.equal(tx.substep, 'observed');
  assert.equal(tx.transactionFingerprint, reviewed.head);
  assert.equal(tx.final.manifestFingerprint, reviewed.manifest);
  assert.equal(tx.final.resourceProof, reviewed.resource);
  assert.equal(tx.transition.expectedAfterResourceFingerprint, reviewed.platformResource);
  assert.equal(tx.candidate.applicationManifestFingerprint, candidate.release.applicationFingerprint);
  const file = (root, path) => candidate.tree[root].find(item => item.kind === 'file' && item.path === path).sha256;
  return { ...reviewed, root: `/opt/gjc-${state}-v3`, stopped: state === 'stopped', serviceKey: tx.serviceKey,
    application: tx.candidate.applicationManifestFingerprint, node: file('controller', 'runtime/bin/node'),
    busctl: file('system', 'usr/bin/busctl'), bridge: file('controller', 'native-control/build/Release/service-status-bridge.node'),
    canonicalPolicy: candidate.policies.canonicalPolicy.sha256, privatePolicy: candidate.policies.privatePolicy.sha256 };
}

export function statusSpecification(spec) {
  const object = path => spec.objects.find(item => item.path === path);
  const install = object(`${src}/service-linux-first-installation.js`).id;
  const adapter = object(slot).id;
  const execution = object(`${src}/service-linux-status-execution.js`).id;
  const removed = spec.loadEdges.filter(edge => edge.from === install);
  assert.deepEqual(removed, [{ from: install, to: object(`${src}/service-linux-first-install-adapter.js`).id,
    mechanism: 'import', specifier: './service-linux-first-install-adapter.js' }]);
  for (const name of ['service-linux-status-installation.js', 'service-status-native-policy-binding.js']) {
    assert(spec.loadEdges.some(edge => edge.from === execution && edge.mechanism === 'import' &&
      edge.to === object(`${src}/${name}`).id && edge.specifier === `./${name}`));
  }
  assert(!spec.loadEdges.some(edge => edge.from === adapter));
  const assertions = spec.loadPathAssertions.filter(({ edge }) => edge.from !== install);
  // The inventory records logical image paths. The adapter uses the verified
  // descriptor for both dlopen and execution, never a caller-provided path.
  for (const [path, mechanism, specifier] of [
    [`${src}/service-linux.js`, 'import', './service-linux.js'],
    ['shared/strict-json.js', 'import', '../../shared/strict-json.js'],
    ['usr/bin/busctl', 'exec', '/usr/bin/busctl'],
    ['native-control/build/Release/service-status-bridge.node', 'require', '../build/Release/service-status-bridge.node'],
  ]) {
    const { id, root } = object(path);
    assertions.push({ edge: { from: adapter, to: id, mechanism, specifier },
      entry: { path, root, mode: root === 'system' ? 'absolute-system' : 'module-relative' }, aliases: [] });
  }
  assertions.sort((a, b) => compareControllerLoadEdges(a.edge, b.edge));
  return canonicalJsonBytes({ ...spec, loadEdges: assertions.map(row => row.edge), loadPathAssertions: assertions }, limits);
}

async function prepare(candidateRoot, reviewedPath, transactionPath, state) {
  assert.equal(process.platform, 'linux');
  assert.equal(process.arch, 'x64');
  assert.deepEqual([process.getuid(), process.geteuid(), process.getgid(), process.getegid()], [1000, 1000, 1000, 1000]);
  assert(process.getgroups().every(id => id === 1000));
  const reviewed = read(reviewedPath);
  assert.equal(readFileSync('/etc/machine-id', 'ascii').trim(), reviewed.machine);
  assert.equal(readFileSync('/proc/sys/kernel/random/boot_id', 'ascii').trim(), reviewed.boot);
  const candidate = await inspectFirstInstallCandidate({ candidate: candidateRoot });
  const pins = statusPins(candidate, reviewed, read(transactionPath), state);
  const systemStagingDirectory = join(candidateRoot, 'system');
  for (const file of candidate.tree.system.filter(item => item.kind === 'file')) {
    assert.equal(hash(readFileSync(`/${file.path}`)), file.sha256, file.path);
  }
  const stage = mkdtempSync(join(process.cwd(), 'v3-status-'));
  const controller = join(stage, 'controller');
  const aliases = candidate.tree.controller.filter(item => item.kind === 'symlink');
  process.umask(0o022);
  cpSync(join(candidateRoot, 'controller'), controller, { recursive: true, verbatimSymlinks: true, force: false, errorOnExist: true });
  assert.deepEqual(await inventoryFirstInstallTree(controller, aliases), candidate.tree.controller);
  const changed = new Map();
  function replace(path, bytes) {
    const file = join(controller, path);
    assert(lstatSync(file).isFile());
    unlinkSync(file);
    writeFileSync(file, bytes, { flag: 'wx', mode: 0o444 });
    changed.set(path, hash(bytes));
  }
  const dormant = `${src}/service-linux-first-installation.js`;
  replace(dormant, readFileSync(join(source, dormant)));
  const template = readFileSync(join(source, fixture, 'service-linux-v3-status.template.mjs'), 'utf8');
  replace(slot, `const pins = Object.freeze(${canonicalJsonBytes(pins)});\n${template}`);
  const specPath = `${src}/service-status-code-specification.json`;
  const specificationBytes = statusSpecification(read(join(controller, specPath)));
  replace(specPath, specificationBytes);
  const wrapper = `${src}/service-controller-private-inventory.generated.js`;
  unlinkSync(join(controller, wrapper));
  const { outputPath, inventory } = await buildControllerInventory({ stagingDirectory: controller,
    systemStagingDirectory, specificationBytes });
  assert.equal(outputPath, join(controller, wrapper));
  const inventoryWrapperSha256 = hash(readFileSync(outputPath));
  changed.set(wrapper, inventoryWrapperSha256);
  assert.deepEqual(await inventoryFirstInstallTree(systemStagingDirectory), candidate.tree.system);
  const measured = await inventoryFirstInstallTree(controller, aliases);
  assert.equal(measured.length, candidate.tree.controller.length);
  for (const [index, item] of measured.entries()) {
    const before = candidate.tree.controller[index];
    if (changed.has(item.path)) {
      assert.equal(item.path, before.path);
      assert.equal(item.kind, 'file');
      assert.equal(item.sha256, changed.get(item.path));
    } else assert.deepEqual(item, before);
  }
  const binding = canonicalJsonBytes({ generation: pins.generation, inventoryWrapperSha256,
    roles: candidate.subjects.roles, managementGid: candidate.subjects.managementGid, ...candidate.policies });
  writeFileSync(join(stage, 'binding.json'), binding, { flag: 'wx', mode: 0o444 });
  mkdirSync(join(stage, 'bin'), { mode: 0o755 });
  const launcher = join(stage, 'bin/gjc-remote-service');
  const launcherSource = readFileSync(join(source, fixture, 'service-linux-status-launch.c'), 'utf8');
  assert.equal(launcherSource.split('/opt/gjc-running-dwait-v1').length, 2);
  execFileSync('/usr/bin/gcc', ['-std=c17', '-O2', '-Wall', '-Wextra', '-Werror', '-fstack-protector-strong',
    '-Wl,-z,relro,-z,now', '-x', 'c', '-', '-o', launcher], { env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' },
    input: launcherSource.replace('/opt/gjc-running-dwait-v1', pins.root) });
  chmodSync(launcher, 0o555);
  console.log(JSON.stringify({ stage, pins, binding: hash(binding), launcher: hash(readFileSync(launcher)),
    objects: inventory.objects.length, edges: inventory.loadEdges.length, inputs: Object.fromEntries(changed),
    copy: await firstInstallCopySha256(stage) }, null, 2));
}

if (import.meta.main) {
  assert.equal(process.argv.length, 6);
  await prepare(...process.argv.slice(2));
}
