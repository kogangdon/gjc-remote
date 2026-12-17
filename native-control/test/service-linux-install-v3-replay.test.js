// Explicit offline replay. Never invoke the launcher, manager or daemon.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import test from 'node:test';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { prepareInputs } from '../test-fixtures/v3-replay-inputs.mjs';
import { oracle } from '../test-fixtures/v3-replay-oracle.mjs';
import { setupReplay } from '../test-fixtures/v3-replay-js.mjs';
import { spliceReservation } from '../test-fixtures/v3-replay-splice.mjs';

const base = '/tmp/issue240-v3.dOLVdnYf';
const offline = '/home/gjc-status-test/.cache/first-install.vlXABKRl/offline';
const { REPLAY_ARM: arm, REPLAY_CASE: scenario, REPLAY_BINARY: binary } = process.env;
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const expected = { files: 33425, dirs: 2095, bytes: 397439586,
  digest: '3348766c6b17c3acb4c9dcf47cb66e2107e1aa10b7043f9f439bda2dbfa38996' };
// Actual atomic writes take effect before the injected lost acknowledgement.
const cuts = new Map([
  ['intent-entry', [3, 2]], ['intent-head', [3, 3]],
  ['observed-entry', [4, 3]], ['observed-head', [4, 4]],
]);
const publishedFaults = ['sequence-cas', 'head-rollback', 'leaf-close', 'parent-close', 'error-ambiguity', 'error-proxy'];
const early = ['source-drift', 'second-pass', 'lock', 'nonce', 'proxy', 'writes', 'actor',
  'wrong-root', 'post-barrier', 'layout-drift', 'alias-drift', 'acl-qualifier', ...publishedFaults];

function load(root) {
  assert.equal(fs.realpathSync.native(binary), binary);
  assert.match(binary, /^\/tmp\/issue240-v3\.dOLVdnYf\/pair\.[a-zA-Z0-9]{8}\/(control|deferred)\/controller\.node$/);
  assert(binary.endsWith(`/${arm}/controller.node`));
  const fd = fs.openSync(binary, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    const stat = fs.fstatSync(fd);
    assert(stat.isFile() && stat.uid === 1000 && stat.nlink === 1 && !(stat.mode & 0o077));
    const digest = hash(fs.readFileSync(fd));
    assert.equal(digest, process.env.REPLAY_SHA256);
    process.env.TEST_ROOT = root;
    const image = { exports: {} };
    process.dlopen(image, `/proc/self/fd/${fd}`);
    assert.equal(fs.fstatSync(fd).ctimeMs, stat.ctimeMs);
    const observer = globalThis.__v3observer;
    delete globalThis.__v3observer;
    return { addon: image.exports, observer, digest };
  } finally { fs.closeSync(fd); }
}

function controlDigest(path) {
  const digest = createHash('sha256');
  function scan(file) {
    const st = fs.lstatSync(file, { bigint: true });
    assert.equal(st.uid, 1000n);
    assert(st.isDirectory() || (st.isFile() && st.nlink === 1n));
    const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    try {
      assert.equal(fs.fstatSync(fd, { bigint: true }).ino, st.ino);
      digest.update(`${st.dev}:${st.ino}:${st.ctimeNs}:${st.mode}:${st.size}\n`);
      if (st.isFile()) digest.update(fs.readFileSync(fd));
      else for (const name of fs.readdirSync(`/proc/self/fd/${fd}`).sort()) {
        digest.update(JSON.stringify(name));
        scan(`/proc/self/fd/${fd}/${name}`);
      }
    } finally { fs.closeSync(fd); }
  }
  scan(path);
  return digest.digest('hex');
}

function diagnostics(error) {
  for (let i = 0; error && i < 10; i++, error = error.cause) {
    const { code, operation, ambiguous, writes, reason } = error;
    console.log(JSON.stringify({ code, operation, ambiguous, writes, reason,
      frames: error.stack?.split('\n').filter(line => line.startsWith('    at ')).slice(0, 5) }));
  }
}

// Only intercept receipts after invoking the real operations. Keep ordinary
// body bytes out of the trace. Use the same sample points in both arms.
function traceCalls(raw, addon, observer, scope, inner) {
  const events = [];
  const heads = [];
  const parents = new WeakMap();
  const criticalPaths = [];
  let bootstrap;
  const counts = { files: 0, critical: 0, layout: 0, maxDescriptors: 0, peakWithoutPins: 0 };
  const mark = name => events.push({ name, ms: performance.now() });
  const sample = () => {
    const open = fs.readdirSync('/proc/self/fd').length;
    counts.maxDescriptors = Math.max(counts.maxDescriptors, open);
    counts.peakWithoutPins = Math.max(counts.peakWithoutPins, open - observer.metrics().observerPins);
  };
  let sealing = false, sealed = false;
  function drift() {
    const staging = `${inner}/opt/gjc-remote/.staging`;
    assert.equal(fs.realpathSync.native(staging), staging);
    const dirs = fs.readdirSync(staging).filter(name => name.endsWith('-application'));
    assert.equal(dirs.length, 1);
    const root = `${staging}/${dirs[0]}/candidate`;
    const file = scenario === 'alias-drift'
      ? `${root}/node_modules/@gjc-remote/native-control/build/Release/native-control.manifest.json`
      : scenario === 'acl-qualifier' ? `${inner}/etc/gjc-first-install/g003-first-install-v1`
      : root;
    assert.equal(fs.realpathSync.native(file), file);
    const st = fs.lstatSync(file);
    assert.equal(st.uid, 1000);
    if (scenario === 'alias-drift') {
      assert(st.isFile() && st.nlink === 1 && st.size > 0);
      const bytes = fs.readFileSync(file);
      bytes[0] ^= 1;
      fs.chmodSync(file, 0o600);
      try { fs.writeFileSync(file, bytes); } finally { fs.chmodSync(file, st.mode & 0o777); }
    } else if (scenario === 'acl-qualifier') {
      accessAcl(file, true, false, 998);
    } else if (scenario === 'layout-drift') {
      fs.renameSync(`${root}/bundle-files.json`, `${root}/renamed.json`);
    } else {
      assert(st.isDirectory());
      fs.chmodSync(file, 0o700);
    }
    mark(`fault:${scenario}`);
  }
  const native = Object.freeze({ ...raw,
    open_service_directory(parent, name, ...rest) {
      const result = raw.open_service_directory(parent, name, ...rest);
      if (parents.has(parent) && result) parents.set(result.handle, `${parents.get(parent)}${name}/`);
      return result;
    },
    open_service_artifact_reader(...args) {
      const result = raw.open_service_artifact_reader(...args);
      if (!sealed && result && parents.has(args[0])) {
        criticalPaths.push(parents.get(args[0]) + args[1]);
        counts.critical++;
      }
      return result;
    },
    publish_service_file_atomic(...args) {
      if (scenario === 'sequence-cas' && args[1] === 'application-linux-x64.json') {
        const revision = JSON.parse(args[2]).revision;
        if (revision === 1) bootstrap = args[3];
        if (revision === 2) {
          // Both receipts are genuine, but only one is current.
          assert.equal(JSON.parse(bootstrap.bytes).revision, 0);
          assert.equal(JSON.parse(args[3].bytes).revision, 1);
          args[3] = bootstrap;
          mark('fault:sequence-cas');
          try { return raw.publish_service_file_atomic(...args); }
          catch (error) {
            assert.equal(error.code, 'SERVICE_STALE');
            assert.equal(error.writes, 0);
            mark('cas-stale');
            throw error;
          }
        }
      }
      const result = raw.publish_service_file_atomic(...args);
      const name = args[1];
      if (/^entry-[0-9]+\.json$/.test(name)) mark(JSON.parse(args[2]).phase);
      if (name === 'head.json') { heads.push(Buffer.from(args[2])); mark('head'); }
      if (name === 'application-linux-x64.json') mark(`sequence:${JSON.parse(args[2]).committedSequence}`);
      if (cuts.has(scenario)) {
        const [entry, head] = cuts.get(scenario);
        if ((head === entry && name === 'head.json' && heads.length === head) ||
            (head !== entry && name === `entry-${String(entry).padStart(16, '0')}.json`)) {
          throw Object.assign(new Error('lost durable receipt'), { code: 'SERVICE_IO_FAILED',
            operation: 'publish_service_file_atomic', writes: result.writes, ambiguous: true });
        }
      }
      return result;
    },
  });
  const extension = Object.freeze({
    begin(...args) {
      if (scenario === 'wrong-root') args[0] = args[1];
      if (scenario === 'lock') args[1] = args[0];
      if (scenario === 'nonce') args[2].transactionNonce = '0'.repeat(args[2].transactionNonce.length);
      const result = addon.begin_install_v3(...args);
      parents.set(args[0], '');
      mark('begin'); sample();
      return result;
    },
    consume(...args) {
      const result = addon.consume_install_v3(...args);
      if (scenario === 'proxy') return new Proxy(result, { get() { assert.fail('proxy receipt accessed'); } });
      if (scenario === 'writes') return { identity: result.identity };
      if (args[1].final && ++counts.files % 1024 === 0) sample();
      if (counts.files === expected.files) {
        mark('last-file');
        if (scenario === 'alias-drift' || scenario === 'acl-qualifier') drift();
      }
      return result;
    },
    seal(...args) {
      if (!sealing) {
        assert.deepEqual(scope.source(), { eof: 2, retired: 1 });
        mark('first-seal'); sealing = true; sample();
      }
      const result = addon.seal_install_v3(...args);
      if (++counts.layout === expected.dirs) {
        sealed = true; mark('barrier-return'); sample();
        if (['post-barrier', 'layout-drift'].includes(scenario)) drift();
      }
      return result;
    },
    publish(...args) {
      mark('rename-start');
      const result = addon.publish_install_v3(...args);
      mark('rename-return');
      if (scenario === 'error-ambiguity') {
        throw Object.assign(new Error('missing ambiguity'), { code: 'SERVICE_IO_FAILED', operation: 'publish_install_v3', writes: 0 });
      }
      if (scenario === 'error-proxy') {
        const trap = () => { mark('unsafe-trap'); throw new Error('receipt accessed'); };
        throw new Proxy({}, { get: trap, getOwnPropertyDescriptor: trap });
      }
      return result;
    },
    close(...args) {
      mark('close');
      const result = addon.close_install_v3(...args);
      if (scenario === 'head-rollback' && heads.length === 4) {
        const dir = `${inner}/var/lib/gjc-remote/service-control/transaction`;
        const keys = fs.readdirSync(dir);
        assert.equal(keys.length, 1);
        const file = `${dir}/${keys[0]}/head.json`;
        assert.equal(fs.realpathSync.native(file), file);
        assert(fs.readFileSync(file).equals(heads[3]));
        fs.writeFileSync(file, heads[2], { flush: true });
        mark('fault:head-rollback');
      }
      return result;
    },
  });
  return { native, extension, events, counts, heads, criticalPaths };
}

// Derive independently from the signed inventory, not the verifier's chosen
// entries. The older graph count excluded the inventory and non-root metadata.
function selectedPaths(candidate) {
  return candidate.inspection.files.map(entry => entry.path).filter(path =>
    ['bundle-files.json', 'bun.lock', candidate.manifest.entrypoints.daemon].includes(path) ||
    /(?:^|\/)package\.json$/.test(path) ||
    /\/src\/(?:config\/config-schema-version|session\/session-manager|dirs|env-file)\.ts$/.test(path) ||
    /^(?:.*node_modules\/@gjc-remote\/)?native-control\/(?:build\/Release\/(?:native_control\.node|native-control\.manifest\.json(?:\.sig)?)|release-keys\/trusted\.json)$/.test(path)
  ).sort();
}

// Damage only the throwaway physical inputs after the positive observation.
// The status actor never receives a write handle or a repair operation.
async function corruptControls(control, key, heads, observer, status) {
  const journal = `${control}/transaction/${key}`;
  const history = `${control}/floor/history`;
  const reserve = fs.readdirSync(history).find(name => name.includes('-reserve-'));
  assert(reserve);
  const entry = `${journal}/entry-0000000000000003.json`;
  const original = JSON.parse(fs.readFileSync(entry));
  assert.equal(original.phase, 'publication-intent');
  const refused = [];
  for (const [name, path, altered] of [
    ['pending', `${journal}/head.json`, heads.at(-2)],
    ['mixed', entry, canonicalJsonBytes({ ...original, schemaVersion: 2, evidenceProfile: 'linux-package-v2' })],
    ['history', `${history}/${reserve}/state.json`, fs.readFileSync(`${history}/application-linux-x64-r0000000000000000-bootstrap/state.json`)],
  ]) {
    assert.equal(fs.realpathSync.native(path), path);
    const fd = fs.openSync(path, fs.constants.O_RDWR | fs.constants.O_NOFOLLOW);
    const st = fs.fstatSync(fd);
    assert(st.isFile() && st.uid === 1000 && st.nlink === 1);
    const originalBytes = fs.readFileSync(fd);
    function replace(bytes) {
      assert.equal(fs.writeSync(fd, bytes, 0, bytes.length, 0), bytes.length);
      fs.ftruncateSync(fd, bytes.length);
      fs.fsyncSync(fd);
    }
    try {
      assert(!originalBytes.equals(altered));
      replace(altered);
      const digest = controlDigest(control);
      await assert.rejects(status(), error => {
        refused.push({ name, code: error.code, operation: error.operation, writes: error.writes });
        return ['SERVICE_MANUAL_CLEANUP', 'SERVICE_PENDING', 'SERVICE_STALE', 'SERVICE_INVALID',
          'SERVICE_SCOPE_MISMATCH', 'SERVICE_UNSUPPORTED'].includes(error.code) && error.writes === 0;
      });
      assert.equal(controlDigest(control), digest);
    } finally {
      try { replace(originalBytes); } finally { fs.closeSync(fd); }
    }
    assert.equal((await status()).ownership, 'owned');
  }
  for (const name of ['wrong-phase-reservation', 'commit-high-water']) {
    await spliceReservation(control, key, observer, name, async () => {
      const digest = controlDigest(control);
      await assert.rejects(status(), error => {
        refused.push({ name, code: error.code, operation: error.operation, writes: error.writes });
        return error.code === 'SERVICE_MANUAL_CLEANUP' && error.operation === 'validate_package_settlement' && error.writes === 0;
      });
      assert.equal(controlDigest(control), digest);
    });
    assert.equal((await status()).ownership, 'owned');
  }
  console.log('REFUSED', JSON.stringify(refused));
}

// Linux POSIX ACL xattr uses little-endian version 2 and sorted numeric
// qualifiers. Never resolve a fixture identity through ambient NSS.
function accessAcl(file, directory, masked = false, daemon = 997) {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW |
    (directory ? fs.constants.O_DIRECTORY : 0));
  try {
    assert.equal(fs.fstatSync(fd).uid, 1000);
    const read = directory ? 5 : 4;
    const entries = [[1, directory ? 7 : 6], ...[995, daemon, 61000].map(id => [2, read, id]),
      [4, 0], [16, masked ? 4 : read], [32, masked ? 5 : 0]];
    const data = Buffer.alloc(4 + entries.length * 8);
    data.writeUInt32LE(2);
    entries.forEach(([tag, mode, id = 0xffffffff], i) => {
      data.writeUInt16LE(tag, 4 + 8 * i);
      data.writeUInt16LE(mode, 6 + 8 * i);
      data.writeUInt32LE(id, 8 + 8 * i);
    });
    execFileSync('/usr/bin/python3', ['-I', '-S', '-c',
      'import os,sys; os.setxattr(3, \"system.posix_acl_access\", bytes.fromhex(sys.argv[1]))', data.toString('hex')],
    { env: {}, stdio: ['ignore', 'ignore', 'pipe', fd], timeout: 2000 });
  } finally { fs.closeSync(fd); }
}

test('private V3 replay with actual application, locks, settlement and modeled manager', {
  skip: !binary, timeout: 850000,
}, async () => {
  assert(['control', 'deferred'].includes(arm));
  assert(['positive', 'status-faults', 'root-mode', 'root-mask', 'manager-view', 'swapped-owner', 'root-replaced', 'late-eio', 'source-close',
    ...early, ...cuts.keys()].includes(scenario));
  const inputs = await prepareInputs(base, offline);
  const { root, source, roles, request, hostState } = inputs;
  assert.match(root, /^\/tmp\/issue240-v3\.dOLVdnYf\/run-[a-zA-Z0-9]{6}$/);
  const inner = `${root}/rootfs`;
  const control = `${inner}/var/lib/gjc-remote/service-control`;
  if (scenario === 'root-mode') fs.chmodSync(inner, 0o700);
  if (scenario === 'root-mask') accessAcl(inner, true, true);
  const config = `${inner}/etc/gjc-first-install/g003-first-install-v1`;
  accessAcl(config, true);
  accessAcl(`${config}/service-authority.json`, false);
  assert.equal(fs.lstatSync(`${inner}/opt`).mode & 0o777, 0o755);
  const { addon, observer, digest } = load(root);
  const scope = await setupReplay(root, observer);
  let candidate, retire;
  try {
    const { assertControllerNativeExports } = await import('../src/service-controller-native-provenance.js');
    assertControllerNativeExports(addon);
    const { createServiceNativeFactory } = await import('../src/service-native.js');
    const { verifyLinuxFirstInstallCandidate, closeLinuxFirstInstallCandidate,
      installLinuxCandidateInternal } = await import('../src/service-linux-install-candidate.js');
    retire = closeLinuxFirstInstallCandidate;
    const { createLinuxInstallStoreInternal, createLinuxPackageStatusStoreInternal } = await import('../src/service-store.js');
    const { createLinuxFirstInstallCompatibility } = await import('../src/service-compatibility.js');
    const { managerNative, modeledManager } = await import('../test-fixtures/v3-replay-manager.mjs');
    const binding = await inputs.bind();
    const trace = traceCalls(createServiceNativeFactory(() => addon)({ roles }), addon, observer, scope, inner);
    const { extension, events, counts } = trace;
    const native = managerNative(trace.native);
    const compatibility = createLinuxFirstInstallCompatibility({ native });
    const start = performance.now(), cpu = process.cpuUsage();
    candidate = await verifyLinuxFirstInstallCandidate(source);
    const verifiedMs = performance.now() - start;
    await assert.rejects(installLinuxCandidateInternal(candidate, Object.freeze({ deliver: assert.fail })),
      { code: 'SERVICE_SCOPE_MISMATCH', writes: 0 });
    if (scenario === 'root-replaced') {
      fs.renameSync(inner, `${root}/original`);
      fs.mkdirSync(inner, { mode: 0o700 });
    }
    if (['manager-view', 'root-replaced', 'swapped-owner'].includes(scenario)) {
      await assert.rejects(compatibility.verifyPublicationProtectionPrerequisite({ candidate, binding }),
        error => error.writes === 0 && /^SERVICE_/.test(error.code));
      assert.equal(observer.metrics().initial, 0);
      return;
    }
    await compatibility.verifyPublicationProtectionPrerequisite({ candidate, binding });
    const options = { native, roles, target: binding.target, platform: 'linux', architecture: 'x64' };
    const store = createLinuxInstallStoreInternal(options, extension, Object.freeze({ candidate, binding, request, compatibility,
      checkpoint() { assert(performance.now() - start < 600000); },
      preparedState(session) { assert.equal(session.serviceKey, binding.serviceKey); return hostState; },
    }));
    const manager = modeledManager({ native, store, request, binding, candidate, compatibility, hostState, observer });
    if (early.includes(scenario)) {
      if (scenario === 'actor') assert.equal(observer.management(), true);
      let failure;
      await assert.rejects(manager.install(), error => {
        failure = { code: error.code, operation: error.operation, writes: error.writes, ambiguous: error.ambiguous };
        return /^SERVICE_/.test(error.code);
      });
      const metrics = observer.metrics();
      console.log('EARLY', JSON.stringify({ scenario, failure, events, metrics, source: scope.source() }));
      const renamed = publishedFaults.includes(scenario);
      assert.equal(metrics.barriers, Number(['post-barrier', 'layout-drift'].includes(scenario) || renamed));
      assert.equal(metrics.rename, Number(renamed));
      assert(!events.some(e => ['sequence:15', 'committed'].includes(e.name)));
      if (!renamed) assert(!events.some(e => e.name === 'publication-intent'));
      if (['post-barrier', 'layout-drift', 'alias-drift', 'acl-qualifier', 'sequence-cas', 'head-rollback'].includes(scenario)) {
        assert(events.some(e => e.name === `fault:${scenario}`));
      }
      if (renamed) {
        const lost = scenario.startsWith('error-');
        const cas = scenario === 'sequence-cas';
        const read = name => JSON.parse(fs.readFileSync(`${control}/${name}`));
        const floor = read('floor/application-linux-x64.json');
        const witness = read('floor/application-linux-x64.witness.json');
        const commits = fs.readdirSync(`${control}/floor/history`).filter(n => n.includes('-commit-'));
        const tx = `transaction/${binding.serviceKey}`;
        const head = read(`${tx}/head.json`);
        const names = fs.readdirSync(`${control}/${tx}`).filter(n => /^entry-/.test(n)).sort();
        const latest = read(`${tx}/${names.at(-1)}`);
        assert.equal(floor.revision, 1);
        assert.equal(floor.committedSequence, 0);
        assert.equal(floor.activeReservation.transactionId, latest.transactionId);
        assert.equal(commits.length, Number(cas));
        if (cas) {
          assert(events.some(e => e.name === 'cas-stale'));
          const attempt = `floor/history/${commits[0]}`;
          assert.deepEqual(fs.readdirSync(`${control}/${attempt}`), ['intent.json']);
          assert.deepEqual(read(`${attempt}/intent.json`).intendedWitness, witness);
        } else assert.equal(witness.state, 'stable');
        assert.equal(names.length, lost ? 3 : 4);
        assert.equal(latest.phase, lost ? 'publication-intent' : 'publication-observed');
        assert.equal(head.sequence, lost || scenario === 'head-rollback' ? 3 : 4);
        assert.equal(head.transactionFingerprint, read(`${tx}/${names[head.sequence - 1]}`).transactionFingerprint);
        assert(failure.writes > expected.files);
        if (lost || scenario.endsWith('-close')) assert.equal(failure.ambiguous, true);
        assert.equal(metrics.lostClose, Number(scenario.endsWith('-close')));
        assert(!events.some(e => e.name === 'unsafe-trap'));
        assert(fs.statSync(`${inner}/opt/gjc-remote/releases/${candidate.manifest.archive.sha256}`).isDirectory());
        console.log('PREFIX', JSON.stringify({ scenario, head: head.sequence, phase: latest.phase,
          entries: names.length, committed: floor.committedSequence, witness: witness.state, commitAttempts: commits.length }));
      }
      if (['lock', 'nonce', 'actor', 'source-drift', 'wrong-root'].includes(scenario)) assert(!events.some(e => e.name === 'begin'));
      if (['writes', 'proxy'].includes(scenario)) {
        assert(events.some(e => e.name === 'begin'));
        assert.equal(failure.ambiguous, true);
        assert.equal(scope.source().retired, 1);
      }
      if (scenario === 'second-pass') assert.deepEqual(scope.source(), { eof: 2, retired: 1 });
      return;
    }
    if (scenario.startsWith('root-')) {
      await assert.rejects(manager.install(), error => {
        diagnostics(error);
        return error.code === 'SERVICE_ACCESS_DENIED';
      });
      assert.equal(observer.metrics().initial, 0);
      assert.equal(fs.existsSync(`${inner}/opt/gjc-remote/.staging`), false);
      console.log(JSON.stringify({ arm, scenario, root, digest, refusedBeforeStaging: true }));
      return;
    }
    if (scenario === 'late-eio' || scenario === 'source-close' || cuts.has(scenario)) {
      let failure;
      await assert.rejects(manager.install(), error => {
        diagnostics(error);
        failure = { code: error.code, writes: error.writes, ambiguous: error.ambiguous };
        return error.writes > expected.files && error.ambiguous === true;
      });
      const stats = observer.metrics();
      const [entries, head] = cuts.get(scenario) ?? [2, 2];
      const renamed = entries === 4;
      assert.equal(stats.barriers, Number(scenario !== 'source-close'));
      assert.equal(stats.successfulBarriers, Number(cuts.has(scenario)));
      assert.equal(stats.rename, Number(renamed));
      assert.equal(stats.sourceFlush, Number(renamed));
      assert.equal(stats.destinationFlush, Number(renamed));
      assert.equal(scope.source().retired, 1);
      assert(!events.some(e => ['sequence:15', 'release-published', 'committed'].includes(e.name)));
      const floor = JSON.parse(fs.readFileSync(`${control}/floor/application-linux-x64.json`));
      assert(floor.activeReservation && floor.committedSequence === 0);
      const tx = `${control}/transaction/${binding.serviceKey}`;
      assert.equal(JSON.parse(fs.readFileSync(`${tx}/head.json`)).sequence, head);
      assert.equal(fs.readdirSync(tx).filter(name => name.startsWith('entry-')).length, entries);
      assert.equal(fs.existsSync(`${inner}/opt/gjc-remote/releases/${candidate.manifest.archive.sha256}`), renamed);
      console.log('FAULT', JSON.stringify({ scenario, root, stats, failure, entries, head, events }));
      return;
    }
    const installed = await manager.install();
    const elapsedMs = performance.now() - start, usage = process.cpuUsage(cpu);
    const metrics = observer.metrics();
    const peakRssKiB = process.resourceUsage().maxRSS;
    const openDescriptors = fs.readdirSync('/proc/self/fd').length;
    console.log(JSON.stringify({ root, metrics, elapsedMs, usage }));
    assert.equal(metrics.control, Number(arm === 'control'));
    assert.equal(metrics.initial, 4);
    assert.equal(metrics.directories, expected.dirs - 1);
    assert.equal(metrics.interior, arm === 'control' ? 2 * (expected.dirs - 1) + expected.dirs : 0);
    assert.equal(metrics.barriers, 1);
    assert.equal(metrics.successfulBarriers, 1);
    assert.equal(metrics.rename, 1);
    assert.equal(metrics.sourceFlush, 1);
    assert.equal(metrics.destinationFlush, 1);
    assert.equal(counts.files, expected.files);
    assert.equal(counts.layout, expected.dirs);
    const selected = selectedPaths(candidate);
    assert.deepEqual(trace.criticalPaths.sort(), selected);
    assert.equal(new Set(selected).size, counts.critical);
    counts.criticalPathsSha256 = hash(canonicalJsonBytes(selected));
    const names = events.map(event => event.name);
    let prior = -1;
    for (const event of ['prepared', 'sequence-reserved', 'begin', 'last-file', 'first-seal', 'barrier-return',
      'publication-intent', 'rename-start', 'rename-return', 'publication-observed', 'close', 'sequence:15', 'committed']) {
      assert.equal(names.filter(name => name === event).length, 1, event);
      assert(names.indexOf(event) > prior, event);
      prior = names.indexOf(event);
      if (event.startsWith('publication-')) assert.equal(names[prior + 1], 'head');
    }
    const physical = await oracle(root);
    assert.deepEqual(physical, expected);
    const before = controlDigest(control);
    assert.equal(observer.management(), true);
    const reader = () => createLinuxPackageStatusStoreInternal(options);
    const status = await manager.status(reader());
    assert.equal(status.writes, 0);
    const refusals = [];
    for (const probe of ['bracket', 'projection']) {
      await assert.rejects(manager.status(reader(), probe), error => {
        refusals.push({ probe, code: error.code, operation: error.operation, writes: error.writes });
        return error.code === 'SERVICE_STALE' && error.writes === 0 &&
          error.operation === (probe === 'bracket' ? 'replay_bracket' : 'probe_linux_service');
      });
    }
    console.log('PROJECTION', JSON.stringify({ ownership: status.ownership, service: status.service,
      tree: status.tree, startup: status.startupEvidence, writes: status.writes, refusals }));
    assert.equal(controlDigest(control), before);
    if (scenario === 'status-faults') {
      await corruptControls(control, binding.serviceKey, trace.heads, observer, () => manager.status(reader()));
    }
    console.log('REPLAY', JSON.stringify({ root, arm, scenario, digest, metrics, elapsedMs, verifiedMs, usage, peakRssKiB,
      openDescriptors, writes: installed.writes, physical, before, statusWrites: status.writes, evidence: manager.evidence(),
      counts, events, source: scope.source() }));
  } catch (error) {
    console.log(JSON.stringify({ root, metrics: observer.metrics() }));
    diagnostics(error);
    throw error;
  } finally {
    try {
      if (candidate && scenario === 'source-close') await assert.rejects(retire(candidate), { ambiguous: true });
      else if (candidate) await retire(candidate);
    } finally { scope.close(); }
  }
});
