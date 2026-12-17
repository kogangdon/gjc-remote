import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { closeSync, lstatSync, openSync } from 'node:fs';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { constants, tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { buildServiceStatusReceipt } from '@gjc-remote/shared/service-lifecycle-envelope';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { STATUS_MESSAGE_TYPE as T } from '../src/service-status-protocol.js';
import { createStatusTransport } from '../src/service-status-transport.js';
import { REQUEST_LIMITS } from '../src/service-cli.js';
import { capabilities, capabilitySignatures, contractRevision } from '../src/capabilities.js';
import { controllerNativeContract } from '../src/service-controller-native-provenance.js';

// Source invalid-invocation coverage runs on Windows too. Native cases require
// the owner's unsigned Linux source fixture via --session; no authentication,
// installed-service, producer admission, or production-loader proof is claimed.
const addon = process.env.GJC_STATUS_BRIDGE_FIXTURE;
const canonicalAddon = process.env.GJC_STATUS_SERVICE_NATIVE_FIXTURE;
const native = { skip: addon === undefined || canonicalAddon === undefined
  ? 'Existing bridge/canonical Linux fixtures not requested; skip is not close proof' : false,
  timeout: 20000 };
const nonce = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
const entry = new URL('../src/service-status-worker-entrypoint.js', import.meta.url).href;
const emptyClose = { attempted: false, explicitlyClosed: false, closeErrno: null };
const closed = { attempted: true, explicitlyClosed: true, closeErrno: 0 };
const input = canonicalJsonBytes({ schemaVersion: 1, target: { component: 'bot' },
  roles: Object.fromEntries([['management', 65534], ['bot', 1], ['recovery', 2], ['daemon', 3], ['system', 0]]
    .map(([name, uid]) => [name, { kind: 'uid', value: `uid:${uid}` }])) });
const status = { ...buildServiceStatusReceipt({
  component: 'bot', serviceKey: 'bot', platform: 'linux', architecture: process.arch,
  serviceGeneration: 0, manifestFingerprint: null, resourceProof: null, transactionFingerprint: null,
  ownership: 'absent', service: 'missing', activation: 'disabled-not-startable', tree: 'empty',
  startupEvidence: 'none', connectivityObservation: 'unknown', providerHealth: 'unknown', workspaceHealth: 'unknown',
  supervisorProvenance: 'not-applicable', recovery: 'clean', observedAtMs: 1,
}), writes: 0 };
const successful = (scenario) => ['happy', 'input-pending-eof', 'default-native'].includes(scenario);
const canonicalFault = (scenario) => scenario.startsWith('canonical-') &&
  !['canonical-missing', 'canonical-wrong-type'].includes(scenario);
const canonicalUncertain = (scenario) => ['canonical-close-eintr', 'canonical-close-unknown',
  'canonical-close-unknown-errno'].includes(scenario);
const stopAt = (scenario) => ({ 'initial-stop': 1, 'pre-construct-stop': 2, 'post-construct-stop': 3, 'unknown-stop': 3 })[scenario] ?? 0;
const settling = (scenario) => successful(scenario) || canonicalFault(scenario) || stopAt(scenario) !== 0;
const borrowed = (scenario) => ['input-tty', 'input-pending-eof', 'input-delayed-invalid',
  'input-delayed-overflow', 'input-read-error', 'input-close-without-end',
  'input-sticky-overflow', 'input-output-error-pending', 'input-output-close-pending'].includes(scenario);

function requestBytes(scenario) {
  if (['invalid', 'invalid-platform', 'invalid-control', 'invalid-library',
    'input-empty', 'input-empty-close-eintr'].includes(scenario)) return Buffer.alloc(0);
  if (scenario === 'input-max-plus-one') return Buffer.alloc(REQUEST_LIMITS.maxBytes + 1, 32);
  if (scenario === 'input-truncated') return input.subarray(0, input.length - 1);
  if (scenario === 'input-invalid-utf8') return Buffer.from([0xff]);
  if (scenario === 'input-noncanonical') return Buffer.concat([input, Buffer.from('\n')]);
  if (scenario === 'input-schema') return canonicalJsonBytes({ schemaVersion: 1 });
  return input;
}

function bootstrap(scenario) {
  // Isolated TEST-ONLY bootstrap. No callback/path/profile/environment selector
  // is added to production. Sync builtin exports before importing the entry so
  // its real closeSync binding sees the narrowly scoped injected close fault.
  return `
    import assert from 'node:assert/strict';
    import fs from 'node:fs';
    import { syncBuiltinESMExports } from 'node:module';
    import { PassThrough, Writable } from 'node:stream';
    import { validateNativeAddonContract } from ${JSON.stringify(new URL('../src/native-provenance.js', import.meta.url).href)};
    const scenario = ${JSON.stringify(scenario)};
    const settling = ${settling(scenario)};
    const successful = ${successful(scenario)};
    const canonicalFault = ${canonicalFault(scenario)};
    const canonicalUncertain = ${canonicalUncertain(scenario)};
    const stopAt = ${stopAt(scenario)};
    const borrowed = ${borrowed(scenario)};
    const outputPending = ['input-output-error-pending', 'input-output-close-pending'].includes(scenario);
    const input = Buffer.from(${JSON.stringify([...input])});
    const limit = ${REQUEST_LIMITS.maxBytes};
    const realClose = fs.closeSync;
    const realDlopen = process.dlopen;
    const realWrite = process.stdout.write;
    const attempts = { control: 0, module: 0, canonical: 0 };
    const reused = new Set();
    let reportWrites = 0, reportCallbacks = 0;
    let loaderCalls = 0, canonicalLoads = 0, nativeCalls = 0, lifecycleCalls = 0;
    let contractCalls = 0, rootCalls = 0;
    const checkpoints = [];
    const unacceptedCanonical = ['canonical-missing', 'canonical-wrong-type'].includes(scenario);
    let canonicalBefore = null;
    if (unacceptedCanonical) {
      try { canonicalBefore = fs.fstatSync(6, { bigint: true }); } catch (error) { assert.equal(error.code, 'EBADF'); }
    }
    let constructorError = null, loaderError = null, injectedError = null;
    const closeFailure = ['close-failure', 'close-unknown', 'close-unknown-errno',
      'load-close-failure', 'input-empty-close-eintr'].includes(scenario);
    fs.closeSync = (fd) => {
      if (fd === 3) attempts.control += 1;
      if (fd === 6) {
        attempts.canonical += 1;
        assert.equal(attempts.canonical, 1, 'entrypoint never retries uncertain fd6 close');
        assert.equal(unacceptedCanonical, false, 'wrong-type/missing fd6 is not owned');
        realClose(fd);
        if (!canonicalUncertain) return;
        let actualError;
        try { fs.fstatSync(fd); } catch (error) { actualError = error; }
        assert.equal(actualError?.code, 'EBADF');
        assert.equal(actualError.errno, -9);
        for (let count = 0; count < 16 && !reused.has(6); count += 1) reused.add(fs.openSync('/dev/null', 'r'));
        assert.ok(reused.has(6), 'actual released canonical descriptor is reused');
        if (scenario === 'canonical-close-unknown') throw null;
        if (scenario === 'canonical-close-unknown-errno') throw { errno: -0x7fffffff };
        // INJECTED errno after REAL close+reuse, NOT a kernel EINTR claim.
        throw { errno: -${constants.errno.EINTR} };
      }
      if (fd !== 5) return realClose(fd);
      attempts.module += 1;
      assert.equal(attempts.module, 1, 'entrypoint must never retry uncertain fd5 close');
      realClose(fd);
      if (!closeFailure) return;
      // Obtain an actual Node EBADF (not a fabricated code or a second close).
      try { fs.fstatSync(fd); } catch (error) { injectedError = error; }
      assert.equal(injectedError.code, 'EBADF');
      assert.equal(injectedError.errno, -9);
      // Reoccupy fd5 immediately. A retry would now harm another owned file.
      for (let count = 0; count < 16 && !reused.has(5); count += 1) reused.add(fs.openSync('/dev/null', 'r'));
      assert.ok(reused.has(5), 'test must actually reuse the released descriptor');
      if (scenario === 'close-unknown') throw null;
      if (scenario === 'close-unknown-errno') throw { errno: -0x7fffffff, message: 'private close diagnostic' };
      // INJECTED EINTR errno AFTER actual close + reuse, NOT a kernel interruption.
      if (scenario === 'input-empty-close-eintr') throw { errno: -${constants.errno.EINTR} };
      throw injectedError;
    };
    process.dlopen = (module, path) => {
      assert.ok(['/proc/self/fd/5', '/proc/self/fd/6'].includes(path), 'no pathname loader fallback');
      if (path === '/proc/self/fd/6') {
        canonicalLoads += 1;
        assert.equal(canonicalLoads, 1);
        assert.deepEqual(checkpoints, ['INITIAL', 'CONSTRUCT'], 'preload INITIAL/CONSTRUCT share the actual bridge');
        assert.equal(lifecycleCalls, 0);
        if (source) assert.equal(source.readableEnded, true, 'canonical load requires actual EOF');
        try { realDlopen.call(process, module, path); }
        catch (error) { loaderError = error.code; throw error; }
        const descriptors = Object.getOwnPropertyDescriptors(module.exports);
        assert.equal(typeof descriptors.native_control_contract?.value, 'function');
        const contract = descriptors.native_control_contract.value;
        descriptors.native_control_contract.value = function() {
          contractCalls += 1;
          const actual = contract(); // Actual native ABI5rev3/NAPI8, never fabricated success.
          assert.equal(validateNativeAddonContract(actual), true);
          if (scenario === 'canonical-contract-throw') throw Object.freeze(new Error('private contract fault'));
          return scenario === 'canonical-contract-failure' ? { ...actual, contractVersion: -1 } : actual;
        };
        const root = descriptors.open_service_root.value;
        descriptors.open_service_root.value = function(...args) {
          rootCalls += 1;
          assert.equal(scenario, 'default-native', 'no service authority on refusal/model-only paths');
          assert.deepEqual(checkpoints.slice(0, 3), ['INITIAL', 'CONSTRUCT', 'CONSTRUCT']);
          assert.deepEqual(args, ['control', ${JSON.stringify(JSON.parse(input.toString()).roles)}, 'read-existing']);
          const result = root(...args); // REAL owned fixed-root absence, no fake store.
          assert.equal(result, null);
          return result;
        };
        if (scenario === 'canonical-export-failure') delete descriptors.open_service_root;
        module.exports = Object.defineProperties({}, descriptors);
        return;
      }
      loaderCalls += 1;
      assert.equal(path, '/proc/self/fd/5', 'retain the real fixed descriptor loader');
      if (source) assert.equal(source.readableEnded, true, 'actual readable EOF precedes the real loader');
      try { realDlopen.call(process, module, path); }
      catch (error) { loaderError = error.code; throw error; }
      const create = module.exports.createBridge;
      module.exports = { createBridge(fd, bytes) {
        nativeCalls += 1;
        try {
          const bridge = create(fd, scenario === 'constructor-failure' ? Buffer.alloc(15) : bytes);
          return {
            request(type, id, payload) {
              if (type === 1) checkpoints.push(JSON.parse(payload).phase);
              return bridge.request(type, id, payload);
            },
            finish(...args) { return bridge.finish(...args); },
            close() { return bridge.close(); },
          };
        }
        catch (error) { constructorError = error.code; throw error; }
      } };
    };
    let source = null, foreign = null;
    const assertGuard = () => {
      if (!source) return;
      assert.ok(source.listeners('error').some((listener) => listener !== foreign.error),
        'owned input error guard survives through report callback');
    };
    process.stdout.write = function(bytes, callback) {
      reportWrites += 1;
      assertGuard();
      return realWrite.call(this, bytes, (error) => {
        assertGuard();
        reportCallbacks += 1;
        callback(error);
      });
    };
    let startReport, releaseReport;
    const reportStarted = new Promise((resolve) => { startReport = resolve; });
    const outputForeign = () => {};
    // Real controlled Writable: its actual public callback stays owed until
    // the test owner releases _write. Copy the sole report to the existing
    // collector pipe; this is not a second production report or native proof.
    const reportOutput = outputPending ? new Writable({ highWaterMark: 1, write(bytes, encoding, callback) {
      reportWrites += 1;
      assertGuard();
      realWrite.call(process.stdout, bytes);
      releaseReport = callback;
      startReport();
    } }) : null;
    if (reportOutput) {
      for (const event of ['error', 'close', 'drain']) reportOutput.on(event, outputForeign);
      const realReportWrite = reportOutput.write;
      reportOutput.write = function(bytes, callback) {
        return realReportWrite.call(this, bytes, (error) => {
          assertGuard();
          reportCallbacks += 1;
          callback(error);
        });
      };
    }
    syncBuiltinESMExports();
    try {
      const { runStatusWorkerEntrypointInternal } = await import(${JSON.stringify(entry)});
      let consumed = 0, inputCallbacks = 0, consumedResolve;
      const consumedPrefix = new Promise((resolve) => { consumedResolve = resolve; });
      let foreignErrors = 0;
      if (borrowed) {
        // TEST-ONLY borrowed-stream injection, not physical stdin or native
        // authentication qualification. Consume the real parent input first;
        // controlled PassThrough reads/events below still use actual streams.
        const physical = [];
        for await (const bytes of process.stdin) physical.push(bytes);
        assert.deepEqual(Buffer.concat(physical), input);
        source = new PassThrough({ autoDestroy: false });
        if (scenario === 'input-tty') source.isTTY = true;
        foreign = { readable() {}, end() {}, error() { foreignErrors += 1; },
          close() {
            // A queued terminal error must remain guarded after actual close.
            process.nextTick(() => {
              assertGuard();
              source.emit('error', new Error('test queued terminal error'));
            });
          } };
        for (const [event, listener] of Object.entries(foreign)) source.on(event, listener);
        const realRead = source.read;
        source.read = function(size) {
          if (size !== 0) assert.ok(source.listeners('error').length >= 3,
            'foreign listener, dedicated guard and bounded reader coexist before reading');
          const bytes = realRead.call(this, size);
          if (bytes !== null) {
            consumed += bytes.length;
            assert.ok(consumed <= limit + 1, 'reader may consume at most limit+1');
            if (consumed >= input.length) consumedResolve();
          }
          return bytes;
        };
      }
      const outcome = runStatusWorkerEntrypointInternal({
        nonce: scenario === 'invalid' ? null : ${JSON.stringify(nonce.toString('hex'))},
        ...(source ? { stdin: source } : {}),
        ...(reportOutput ? { stdout: reportOutput } : {}),
        ...(scenario === 'default-native' ? {} : { lifecycleFactory: (context) => {
          lifecycleCalls += 1;
          assert.equal(typeof context.options.native.open_service_root, 'function');
          assert.equal('write_service_artifact_batch_v1' in context.options.native, false);
          assert.equal('write_service_artifact_batch_v2' in context.options.native, false);
          assert.equal('writeBatch' in context.options.native, false);
          assert.equal(canonicalLoads, 1);
          assert.equal(contractCalls, 1);
          assert.deepEqual(checkpoints, ['INITIAL', 'CONSTRUCT', 'CONSTRUCT']);
          // MODEL-ONLY happy protocol fixture, never an installed lifecycle.
          return { status: () => (${JSON.stringify(status)}) };
        } }),
      });
      const noActivation = () => {
        assert.equal(loaderCalls, 0);
        assert.equal(canonicalLoads, 0);
        assert.equal(nativeCalls, 0);
        assert.equal(lifecycleCalls, 0);
      };
      if (source && scenario !== 'input-tty') {
        await new Promise((resolve, reject) => source.write(input, (error) => {
          inputCallbacks += 1;
          if (error) reject(error); else resolve();
        }));
        await consumedPrefix;
        noActivation();
        assert.equal(reportWrites, 0, 'consumed prefix is not readable EOF');
        assert.ok(fs.fstatSync(3).isSocket(), 'fd3 remains owned while pending');
        assert.ok(fs.fstatSync(5).isFile(), 'fd5 remains owned while pending');
        assert.ok(fs.fstatSync(6).isFile(), 'fd6 accepted but never loaded while EOF withheld');
        assert.equal(source.destroyed, false);
        if (scenario === 'input-read-error') source.destroy(new Error('test input failure'));
        else if (scenario === 'input-close-without-end') source.destroy();
        else if (scenario === 'input-sticky-overflow') {
          await new Promise((resolve, reject) => source.write(
            Buffer.concat([Buffer.alloc(limit + 1 - input.length, 32), input]), (error) => {
              inputCallbacks += 1;
              if (error) reject(error); else resolve();
            }));
        } else {
          const tail = scenario === 'input-delayed-invalid' || outputPending ? Buffer.from('x') :
            scenario === 'input-delayed-overflow' ? Buffer.alloc(limit + 1 - input.length, 32) : Buffer.alloc(0);
          await new Promise((resolve, reject) => source.end(tail, (error) => {
            inputCallbacks += 1;
            if (error) reject(error); else resolve();
          }));
        }
      }
      if (outputPending) {
        await reportStarted;
        assert.equal(reportCallbacks, 0);
        if (scenario === 'input-output-close-pending') {
          const closed = new Promise((resolve) => reportOutput.once('close', resolve));
          reportOutput.destroy(); // Only the test owner closes controlled output.
          await closed;
        } else reportOutput.emit('error', Object.freeze(new Error('initial report error')));
      }
      const code = await outcome;
      if (outputPending) {
        assert.equal(code, 1, 'logical numeric return does not await an owed callback');
        assert.equal(reportCallbacks, 0);
      }
      if (source) {
        assert.equal(source.destroyed, ['input-read-error', 'input-close-without-end'].includes(scenario),
          'entrypoint never destroys borrowed stdin');
        assertGuard();
        const before = consumed;
        if (scenario === 'input-sticky-overflow') {
          assert.equal(consumed, limit + 1);
          await new Promise((resolve, reject) => source.write(input, (error) => {
            inputCallbacks += 1;
            if (error) reject(error); else resolve();
          }));
        }
        if (!source.closed) {
          source.emit('error', new Error('test late error after report'));
          if (!settling) noActivation();
          assert.equal(consumed, before, 'early refusal must not reread/drain late valid bytes');
          const close = new Promise((resolve) => source.once('close', resolve));
          source.destroy(); // Test owner, not worker, closes the borrowed stream.
          await close;
        }
        if (outputPending) {
          await new Promise(setImmediate);
          assertGuard();
          assert.equal(reportCallbacks, 0, 'actual input close is not output callback proof');
          const ownedInputError = source.listeners('error').filter((listener) => listener !== foreign.error);
          assert.equal(ownedInputError.length, 1);
          for (const event of ['error', 'close', 'drain']) assert.equal(reportOutput.listenerCount(event), 2);
          source.emit('error', Object.freeze(new Error('late input error while report callback owed')));
          reportOutput.emit('error', Object.freeze(new Error('late frozen report error')));
          releaseReport(Object.freeze(new Error('actual report callback failure')));
          assertGuard();
          await new Promise(setImmediate);
          assert.equal(reportCallbacks, 1, 'real Writable callback released, not a timer/exit surrogate');
          for (const event of ['error', 'close', 'drain']) {
            assert.deepEqual(reportOutput.listeners(event), [outputForeign], 'exact deferred output listener removal');
          }
          assert.ok(source.listeners('error').includes(ownedInputError[0]), 'input has its own terminal turn');
        }
        await new Promise(setImmediate);
        for (const [event, listener] of Object.entries(foreign)) {
          assert.deepEqual(source.listeners(event), [listener], 'release only worker-owned listeners: ' + event);
        }
        assert.ok(foreignErrors > 0, 'foreign error listener preserved through real/queued terminal events');
        if (scenario === 'input-tty') assert.equal(consumed, 0, 'TTY refusal performs no reads');
        if (scenario !== 'input-tty') assert.ok(inputCallbacks > 0, 'real injected input write callback');
      }
      assert.equal(reportWrites, 1, 'one real private report write');
      assert.equal(reportCallbacks, 1, outputPending ? 'callback retirement proved separately from return' :
        'entrypoint awaits the actual stdout write callback');
      if (scenario === 'invalid' || scenario === 'invalid-platform' || scenario === 'invalid-control') {
        assert.deepEqual(attempts, { control: 0, module: 0, canonical: 0 });
      } else if (scenario === 'invalid-library') {
        assert.deepEqual(attempts, { control: 1, module: 0, canonical: 0 });
      } else {
        assert.equal(attempts.module, 1);
        assert.equal(attempts.control, settling ? 0 : 1);
        assert.equal(attempts.canonical, unacceptedCanonical ? 0 : 1);
      }
      if (unacceptedCanonical && canonicalBefore !== null) {
        const after = fs.fstatSync(6, { bigint: true });
        assert.equal(after.dev, canonicalBefore.dev);
        assert.equal(after.ino, canonicalBefore.ino, 'unaccepted runtime/directory descriptor remains open');
      }
      if (scenario === 'constructor-failure') {
        assert.equal(nativeCalls, 1);
        assert.equal(constructorError, 'SERVICE_STATUS_PROTOCOL_NONCE', 'actual native constructor callback/code');
      } else assert.equal(nativeCalls, settling ? 1 : 0);
      const loaded = settling || ['constructor-failure', 'load-failure', 'load-close-failure',
        'close-failure', 'close-unknown', 'close-unknown-errno'].includes(scenario);
      assert.equal(loaderCalls, loaded ? 1 : 0, 'observer forwards the actual loader exactly once');
      const canonicalLoaded = settling && ![1, 2].includes(stopAt);
      assert.equal(canonicalLoads, canonicalLoaded ? 1 : 0, 'canonical load requires INITIAL and pre-CONSTRUCT acceptance');
      const validated = canonicalLoaded && scenario !== 'canonical-load-failure' &&
        scenario !== 'canonical-export-failure' && !canonicalUncertain;
      assert.equal(contractCalls, validated ? 1 : 0, 'actual canonical contract observed only at its reachable stage');
      assert.equal(lifecycleCalls, successful && scenario !== 'default-native' ? 1 : 0);
      assert.equal(rootCalls, scenario === 'default-native' ? 1 : 0,
        'only default production lifecycle reaches the real fixed root');
      if (stopAt) assert.deepEqual(checkpoints, ['INITIAL', 'CONSTRUCT', 'CONSTRUCT'].slice(0, stopAt));
      if (canonicalFault) assert.deepEqual(checkpoints, ['INITIAL', 'CONSTRUCT']);
      if (scenario.startsWith('input-') && !settling) noActivation();
      if (scenario.startsWith('load-') || scenario === 'canonical-load-failure') assert.equal(loaderError, 'ERR_DLOPEN_FAILED');
      if (closeFailure) assert.ok(fs.fstatSync(5).isCharacterDevice(), 'uncertain close must not be retried on reused fd5');
      if (canonicalUncertain) assert.ok(fs.fstatSync(6).isCharacterDevice(), 'no close retry on reused fd6');
      assert.equal(code, settling && !canonicalUncertain ? 0 : 1);
      process.exitCode = code;
    } finally {
      fs.closeSync = realClose;
      process.dlopen = realDlopen;
      process.stdout.write = realWrite;
      syncBuiltinESMExports();
      const cleanupErrors = [];
      for (const fd of reused) {
        reused.delete(fd);
        try { realClose(fd); } catch (error) { cleanupErrors.push(error); }
      }
      if (cleanupErrors.length) throw new AggregateError(cleanupErrors, 'test descriptor cleanup failed');
    }
  `;
}

function boundedOutput(onOverflow) {
  const chunks = [];
  let size = 0, overflowed = false;
  return {
    push(bytes) {
      if (overflowed) return;
      if (bytes.length > 4096 - size) {
        overflowed = true;
        onOverflow();
        return;
      }
      size += bytes.length;
      if (bytes.length !== 0) chunks.push(Buffer.from(bytes));
    },
    get size() { return size; },
    get overflowed() { return overflowed; },
    bytes() { return Buffer.concat(chunks, size); },
  };
}

function terminateOwnedChildOnce(child, errors) {
  let attempted = false;
  return (failure) => {
    if (attempted || !child.pid || child.exitCode !== null || child.signalCode !== null) return;
    attempted = true;
    if (failure) errors.push(failure);
    try { child.kill(); } catch (error) { errors.push(error); }
  };
}

async function run(t, scenario) {
  const descriptors = new Set();
  const actors = [];
  const errors = [];
  const closeOwned = (fd) => {
    if (!descriptors.delete(fd)) return;
    try { closeSync(fd); } catch (error) { errors.push(error); }
  };
  // Register ownership/cleanup BEFORE the first acquisition, including every
  // partial startup. Cleanup kills are failures, never actor-success evidence.
  t.after(async () => {
    for (const fd of [...descriptors]) closeOwned(fd);
    for (const { child, terminate } of actors) {
      for (const stream of child.stdio) stream?.destroy();
      terminate(new Error('fixture required cleanup kill'));
    }
    await Promise.all(actors.flatMap(({ actorClosed, streamClosed }) => [actorClosed, ...streamClosed]));
    if (errors.length) throw new AggregateError(errors, 'entrypoint fixture startup/cleanup failed');
  });
  const sourceOnly = scenario === 'invalid' || scenario === 'invalid-platform';
  if (!sourceOnly) {
    assert.equal(process.platform, 'linux');
    assert.ok(['x64', 'arm64'].includes(process.arch));
    for (const path of [addon, canonicalAddon]) {
      assert.equal(typeof path, 'string');
      assert.ok(isAbsolute(path));
      const stat = lstatSync(path);
      assert.ok(stat.isFile() && !stat.isSymbolicLink());
      assert.equal(stat.uid, process.getuid(), 'existing fixture libraries must be owner-built');
    }
    if (scenario === 'default-native') assert.equal(process.getuid(), 65534, 'existing disposable fixture owner');
  }
  let fd = null, canonicalFd = null;
  if (!sourceOnly) {
    const path = scenario === 'invalid-library' ? '/tmp' :
      scenario.startsWith('load-') ? new URL('../src/service-status-worker-entrypoint.js', import.meta.url) : addon;
    fd = openSync(path, 'r');
    descriptors.add(fd);
    if (scenario !== 'canonical-missing') {
      const canonicalPath = scenario === 'canonical-wrong-type' ? '/tmp' :
        scenario === 'canonical-load-failure' ? new URL('../src/service-status-worker-entrypoint.js', import.meta.url) : canonicalAddon;
      canonicalFd = openSync(canonicalPath, 'r');
      descriptors.add(canonicalFd);
    }
  }
  let child;
  try {
    child = spawn(process.execPath, ['--input-type=module', '--eval', bootstrap(scenario)], {
      env: { LANG: 'C', LC_ALL: 'C', TZ: 'UTC' },
      stdio: ['pipe', 'pipe', 'pipe', scenario === 'invalid-control' ? 'ignore' : 'pipe',
        ...(fd === null ? [] : ['ignore', fd, ...(canonicalFd === null ? [] : [canonicalFd])])],
    });
    const guard = (error) => errors.push(error);
    child.on('error', guard);
    const actorClosed = new Promise((resolve) => child.once('close', (code, signal) => {
      setImmediate(() => child.removeListener('error', guard));
      resolve({ code, signal });
    }));
    const streamClosed = child.stdio.filter(Boolean).map((stream) => {
      stream.on('error', guard);
      return new Promise((resolve) => stream.once('close', () => {
        setImmediate(() => stream.removeListener('error', guard));
        resolve();
      }));
    });
    actors.push({ child, actorClosed, streamClosed, terminate: terminateOwnedChildOnce(child, errors) });
  } finally {
    if (fd !== null) closeOwned(fd);
    if (canonicalFd !== null) closeOwned(canonicalFd);
  }
  const collect = (name) => boundedOutput(() => {
    errors.push(new Error(`private ${name} exceeded bound`));
    actors[0].terminate(); // Fixture-only termination; never successful actor evidence.
  });
  const stdout = collect('report'), stderr = collect('diagnostic');
  child.stdout.on('data', (bytes) => stdout.push(bytes));
  child.stderr.on('data', (bytes) => stderr.push(bytes));
  let transport = null, receipt = null, checks = 0, controlBytes = 0;
  const phases = [];
  child.stdio[3]?.on('data', (bytes) => { controlBytes += bytes.length; });
  if (settling(scenario)) {
    transport = createStatusTransport({ stream: child.stdio[3], nonce, role: 'responder', ownership: 'owned',
      onEvent(event) {
        if (event.type === T.CHECK) {
          checks += 1;
          assert.equal(event.requestId, BigInt(checks), 'all CHECKs share one increasing request counter');
          const check = JSON.parse(event.payload);
          phases.push(check.phase);
          if (checks <= 3) {
            assert.deepEqual(check, { operation: 'status', phase: ['INITIAL', 'CONSTRUCT', 'CONSTRUCT'][checks - 1] });
          } else assert.ok(['BEFORE', 'AFTER'].includes(check.phase), 'real native/store checkpoints remain acknowledged');
          if (checks === stopAt(scenario)) {
            transport.stop(Buffer.from(scenario === 'unknown-stop' ? 'fixture denied checkpoint' : 'CALLER_ABORT'));
          }
          transport.respond(event.requestId, Buffer.alloc(0));
        }
        else if (event.type === T.DONE) {
          receipt = JSON.parse(event.payload);
          transport.acknowledge();
        } else assert.fail(`unexpected native worker event ${event.type}`);
      } });
    t.after(() => transport.dispose());
  } else if (child.stdio[3]) {
    child.stdio[3].resume();
    child.stdio[3].on('end', () => child.stdio[3].end());
  }
  let inputCallback = false;
  const inputWritten = new Promise((resolve) => child.stdin.end(requestBytes(scenario), (error) => {
    inputCallback = true;
    if (error) errors.push(error);
    resolve();
  }));
  const result = await actors[0].actorClosed;
  await Promise.all([inputWritten, ...actors[0].streamClosed]);
  // Even overflow waits for actual child close/reap and all stream closes.
  // Never parse a retained prefix or treat a fixture kill as a successful run.
  if (errors.length) throw new AggregateError(errors, 'entrypoint fixture failed');
  const diagnostic = stderr.bytes().toString('utf8');
  assert.equal(result.signal, null, diagnostic);
  assert.equal(result.code, settling(scenario) && !canonicalUncertain(scenario) ? 0 : 1, diagnostic);
  assert.equal(diagnostic, '', 'no raw exception/path/fd output');
  assert.equal(inputCallback, true, 'observe the real private stdin completion callback');
  assert.equal(errors.length, 0);
  if (transport) {
    const [delivery, closure] = await Promise.all([transport.delivery, transport.closed]);
    assert.equal(delivery.ok, true);
    assert.equal(closure.failure, null);
    assert.equal(closure.protocolSettled, true);
    assert.equal(closure.outboundDelivered, true);
    assert.equal(closure.readableEnded, true);
    assert.equal(closure.closeObserved, true);
    assert.equal(closure.closeHadError, false);
    assert.ok(checks > 0);
    assert.equal(receipt.status, successful(scenario) ? 'ok' : 'refused');
    assert.equal(receipt.writes, 0);
    if (stopAt(scenario)) {
      assert.equal(receipt.code, scenario === 'unknown-stop' ? 'SERVICE_IO_FAILED' : 'SERVICE_ABORTED',
        'CHECK refusal stays the primary');
      assert.equal(receipt.ambiguous, scenario === 'unknown-stop');
    }
    if (canonicalFault(scenario)) {
      assert.equal(receipt.code, 'SERVICE_IO_FAILED');
      assert.equal(receipt.ambiguous, true, 'actual post-load activation is not zero-activation proof');
    }
    if (scenario === 'default-native') {
      assert.equal(receipt.receipt.ownership, 'absent');
      assert.equal(receipt.receipt.service, 'missing');
      assert.deepEqual(phases.slice(0, 3), ['INITIAL', 'CONSTRUCT', 'CONSTRUCT']);
      assert.ok(checks > 3, 'default lifecycle actually entered checkpointed store code');
    }
  } else assert.equal(controlBytes, 0, 'refusal/failure sends zero CHECK or other protocol bytes');
  const lines = stdout.bytes().toString('utf8').trim().split('\n');
  assert.equal(lines.length, 1, 'exactly one private report, no second receipt');
  const report = JSON.parse(lines[0]);
  assert.deepEqual(Object.keys(report).sort(), ['bridgeClose', 'canonicalModuleClose', 'computationSettled', 'moduleClose', 'protocolSettled']);
  for (const close of [report.bridgeClose, report.moduleClose, report.canonicalModuleClose]) {
    assert.deepEqual(Object.keys(close).sort(), ['attempted', 'closeErrno', 'explicitlyClosed']);
  }
  return report;
}

// Exercise the real worker and CHECK sequence with inert exports only. Static
// policy selection happens in a disposable source copy, never via worker input.
for (const policy of ['production', 'g004-controller']) {
  test(`MODEL-ONLY static ${policy} worker rejects fd6 contract substitution before lifecycle construction`, {
    skip: process.platform !== 'linux' || process.arch !== 'x64',
  }, async (t) => {
    const root = await mkdtemp(join(tmpdir(), 'gjc-worker-policy-'));
    t.after(() => rm(root, { recursive: true, force: true }));
    const model = pathToFileURL(join(root, 'model.mjs'));
    await writeFile(model, `
      export const process = { platform: 'linux', arch: 'x64', argv: [] };
      export const fstatSync = fd => ({ isSocket: () => fd === 3, isFile: () => fd === 5 || fd === 6 });
      export const closeSync = fd => process.closed.push(fd);
    `);
    const { process: modeled } = await import(model.href);
    const binding = './service-status-native-policy-binding.js';
    const slot = pathToFileURL(join(root, 'binding.mjs'));
    await writeFile(slot, policy === 'production' ? await readFile(new URL(binding, entry)) :
      "export const serviceStatusNativePolicyBinding = 'g004-controller';\n");
    const source = await readFile(new URL(entry), 'utf8');
    assert.ok(source.includes(`from '${binding}'`));
    const fsImport = "import { closeSync, fstatSync } from 'node:fs';";
    assert.ok(source.includes(fsImport), 'never use real descriptors in the model');
    const copy = pathToFileURL(join(root, 'worker.mjs'));
    await writeFile(copy, source
      .replace(fsImport, "import { process, closeSync, fstatSync } from './model.mjs';")
      .replace(/from '(\.\/[^']+\.js)'/g, (_, path) => `from ${JSON.stringify(path === binding ? slot.href : new URL(path, entry).href)}`));
    const { runStatusWorkerEntrypointInternal } = await import(copy.href);
    const stock = { contractVersion: 5, contractRevision, napi: 8, capabilities, capabilitySignatures };
    for (const [contract, accepted] of [
      [stock, policy === 'production'],
      [controllerNativeContract, policy === 'g004-controller'],
      [{ ...controllerNativeContract, contractRevision: contractRevision + 1 }, false],
      [{ ...controllerNativeContract, extra: true }, false],
    ]) {
      const phases = [], loads = [], receipts = [];
      let native, operations = 0;
      modeled.closed = [];
      modeled.dlopen = (module, path) => {
        loads.push(path);
        if (path === '/proc/self/fd/5') {
          module.exports.createBridge = (fd) => ({
            request(type, requestId, payload) {
              phases.push(JSON.parse(payload).phase);
              return { requestId, canceled: false, stop: null, payload: Buffer.alloc(0) };
            },
            finish(payload) { receipts.push(JSON.parse(payload)); return { protocolSettled: true }; },
            close() { modeled.closed.push(fd); return { closeAttempted: true, explicitlyClosed: true, closeErrno: 0 }; },
          });
        } else {
          for (const name of contract.capabilities) module.exports[name] = () => { operations += 1; };
          module.exports.native_control_contract = () => contract;
        }
      };
      const stdin = new PassThrough();
      stdin.end(input);
      const code = await runStatusWorkerEntrypointInternal({
        nonce: nonce.toString('hex'), stdin, stdout: new PassThrough(),
        lifecycleFactory(context) { native = context.options.native; return { status: () => status }; },
      });
      assert.equal(code, 0, 'even refusal must settle and close all owners');
      assert.deepEqual(loads, ['/proc/self/fd/5', '/proc/self/fd/6']);
      assert.deepEqual(modeled.closed, [5, 6, 3]);
      assert.equal(operations, 0);
      assert.equal(receipts.length, 1);
      assert.equal(receipts[0].writes, 0);
      if (accepted) {
        assert.deepEqual(phases, ['INITIAL', 'CONSTRUCT', 'CONSTRUCT']);
        assert.equal(receipts[0].status, 'ok');
        assert.equal(typeof native.open_service_root, 'function');
        assert.equal('write_service_artifact_batch_v1' in native, false);
        assert.equal('write_service_artifact_batch_v2' in native, false);
        assert.equal('writeBatch' in native, false);
      } else {
        assert.deepEqual(phases, ['INITIAL', 'CONSTRUCT']);
        assert.equal(receipts[0].code, 'SERVICE_IO_FAILED');
        assert.equal(receipts[0].ambiguous, true);
        assert.equal(native, undefined);
      }
    }
  });
}

test('fixture collector: exact bound, sticky overflow, and stdout/stderr isolation remain bounded', () => {
  const primary = new Error('earlier primary');
  const cleanup = new Error('kill cleanup failure');
  const errors = [primary];
  let kills = 0;
  const terminate = terminateOwnedChildOnce({ pid: 1, exitCode: null, signalCode: null,
    kill() { kills += 1; throw cleanup; } }, errors);
  const collect = (name) => boundedOutput(() => { errors.push(new Error(name)); terminate(); });
  const stdout = collect('report overflow'), stderr = collect('diagnostic overflow');
  const exact = Buffer.alloc(4096, 1);
  stdout.push(Buffer.alloc(0));
  stdout.push(exact);
  exact.fill(2);
  assert.equal(stdout.size, 4096);
  assert.equal(stdout.overflowed, false);
  assert.equal(stdout.bytes()[0], 1, 'retained bytes are owned copies');
  assert.equal(kills, 0);
  stdout.push(Buffer.alloc(1));
  assert.equal(stdout.overflowed, true);
  stderr.push(Buffer.alloc(4095));
  assert.equal(stderr.overflowed, false, 'one stream cannot poison the other collector');
  stderr.push(Buffer.alloc(2));
  const oversized = Buffer.alloc(8192);
  for (let count = 0; count < 10000; count += 1) {
    stdout.push(oversized);
    stderr.push(oversized);
  }
  terminate(new Error('later cleanup must not retry'));
  assert.equal(stdout.size, 4096);
  assert.equal(stderr.size, 4095);
  assert.equal(stdout.bytes().length, 4096);
  assert.equal(stderr.bytes().length, 4095);
  assert.equal(kills, 1, 'both overflows and later cleanup share one termination attempt');
  assert.deepEqual(errors.map((error) => error.message),
    ['earlier primary', 'report overflow', 'kill cleanup failure', 'diagnostic overflow']);
  assert.equal(errors[0], primary);
  assert.equal(errors[2], cleanup);
  const fresh = collect('fresh overflow');
  fresh.push(oversized);
  assert.equal(fresh.size, 0, 'oversized first chunk is never retained or counted');
  assert.equal(fresh.bytes().length, 0);
  fresh.push(Buffer.alloc(1));
  assert.equal(errors.length, 5);
});

test('source: invalid invocation reports separate unowned module/control evidence without closing runtime descriptors', {
  timeout: 20000,
}, async (t) => {
  assert.deepEqual(await run(t, 'invalid'), {
    computationSettled: false, protocolSettled: false, bridgeClose: emptyClose, moduleClose: emptyClose,
    canonicalModuleClose: emptyClose,
  });
});

test('source: unsupported platform rejects a valid nonce before accepting inherited descriptor ownership', {
  skip: process.platform === 'linux' ? 'Non-Linux invocation case' : false, timeout: 20000,
}, async (t) => {
  assert.deepEqual(await run(t, 'invalid-platform'), {
    computationSettled: false, protocolSettled: false, bridgeClose: emptyClose, moduleClose: emptyClose,
    canonicalModuleClose: emptyClose,
  });
});

test('MODEL-ONLY happy lifecycle with actual Linux bridge/canonical loads settles three closes, report callback and exit independently', native, async (t) => {
  assert.deepEqual(await run(t, 'happy'), {
    computationSettled: true, protocolSettled: true, bridgeClose: closed, moduleClose: closed,
    canonicalModuleClose: closed,
  });
});

for (const scenario of ['constructor-failure', 'load-failure']) {
  test(`actual Linux entrypoint ${scenario} still closes accepted fd5 and caller-owned control exactly once`, native, async (t) => {
    assert.deepEqual(await run(t, scenario), {
      computationSettled: false, protocolSettled: false, bridgeClose: closed, moduleClose: closed,
      canonicalModuleClose: closed,
    });
  });
}

for (const scenario of ['close-failure', 'close-unknown', 'close-unknown-errno', 'load-close-failure']) {
  test(`actual Linux entrypoint ${scenario} never retries uncertain close after actual fd5 reuse`, native, async (t) => {
    assert.deepEqual(await run(t, scenario), {
      computationSettled: false, protocolSettled: false, bridgeClose: closed,
      moduleClose: { attempted: true, explicitlyClosed: false,
        closeErrno: ['close-unknown', 'close-unknown-errno'].includes(scenario) ? null : constants.errno.EBADF },
      canonicalModuleClose: closed,
    });
  });
}

for (const [scenario, bridgeClose] of [['invalid-control', emptyClose], ['invalid-library', closed]]) {
  test(`actual Linux entrypoint ${scenario} never accepts or closes unowned fd5`, native, async (t) => {
    assert.deepEqual(await run(t, scenario), {
      computationSettled: false, protocolSettled: false, bridgeClose, moduleClose: emptyClose,
      canonicalModuleClose: emptyClose,
    });
  });
}

for (const scenario of ['input-empty', 'input-max-plus-one', 'input-truncated', 'input-invalid-utf8',
  'input-noncanonical', 'input-schema', 'input-tty', 'input-delayed-invalid',
  'input-delayed-overflow', 'input-read-error', 'input-close-without-end', 'input-sticky-overflow',
  'input-output-error-pending', 'input-output-close-pending']) {
  test(`actual Linux entrypoint ${scenario} refuses before real loader/constructor/CHECK/lifecycle activation`, native, async (t) => {
    assert.deepEqual(await run(t, scenario), {
      computationSettled: false, protocolSettled: false, bridgeClose: closed, moduleClose: closed,
      canonicalModuleClose: closed,
    });
  });
}

test('actual consumed canonical prefix with withheld EOF retains descriptors and zero activation until controlled EOF', native, async (t) => {
  assert.deepEqual(await run(t, 'input-pending-eof'), {
    computationSettled: true, protocolSettled: true, bridgeClose: closed, moduleClose: closed,
    canonicalModuleClose: closed,
  });
});

test('input refusal plus INJECTED EINTR errno after actual fd5 close/reuse never retries or activates native code', native, async (t) => {
  assert.deepEqual(await run(t, 'input-empty-close-eintr'), {
    computationSettled: false, protocolSettled: false, bridgeClose: closed,
    moduleClose: { attempted: true, explicitlyClosed: false, closeErrno: constants.errno.EINTR },
    canonicalModuleClose: closed,
  });
});

for (const scenario of ['initial-stop', 'pre-construct-stop', 'post-construct-stop', 'unknown-stop']) {
  test(`actual ${scenario} denies service authority; only post-load STOP observes canonical activation`, native, async (t) => {
    assert.deepEqual(await run(t, scenario), {
      computationSettled: true, protocolSettled: true, bridgeClose: closed, moduleClose: closed,
      canonicalModuleClose: closed,
    });
  });
}

for (const scenario of ['canonical-load-failure', 'canonical-export-failure',
  'canonical-contract-failure', 'canonical-contract-throw']) {
  test(`actual forwarded ${scenario} refuses with zero writes, no service authority or pathname fallback`, native, async (t) => {
    assert.deepEqual(await run(t, scenario), {
      computationSettled: true, protocolSettled: true, bridgeClose: closed, moduleClose: closed,
      canonicalModuleClose: closed,
    });
  });
}

for (const scenario of ['canonical-missing', 'canonical-wrong-type']) {
  test(`actual ${scenario} is not accepted/closed and activates neither loader`, native, async (t) => {
    assert.deepEqual(await run(t, scenario), {
      computationSettled: false, protocolSettled: false, bridgeClose: closed, moduleClose: closed,
      canonicalModuleClose: emptyClose,
    });
  });
}

for (const scenario of ['canonical-close-eintr', 'canonical-close-unknown', 'canonical-close-unknown-errno']) {
  test(`actual canonical close/reuse plus INJECTED ${scenario} uncertainty is never retried`, native, async (t) => {
    assert.deepEqual(await run(t, scenario), {
      computationSettled: true, protocolSettled: true, bridgeClose: closed, moduleClose: closed,
      canonicalModuleClose: { attempted: true, explicitlyClosed: false,
        closeErrno: scenario === 'canonical-close-eintr' ? constants.errno.EINTR : null },
    });
  });
}

test('actual default production lifecycle consumes fd6 native and observes owned fixed-root absence, not the model happy receipt', native, async (t) => {
  assert.deepEqual(await run(t, 'default-native'), {
    computationSettled: true, protocolSettled: true, bridgeClose: closed, moduleClose: closed,
    canonicalModuleClose: closed,
  });
});
