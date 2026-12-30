import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { windowsServiceConfigFingerprint } from '../src/service-windows.js';

const require = createRequire(import.meta.url);
const fixture = fileURLToPath(new URL('../test-fixtures/windows-service-addon.cc', import.meta.url));
// The complete set of service manager functions that the product calls.
const SERVICE_MANAGER = ['OpenSCManagerW', 'OpenServiceW', 'CreateServiceW', 'StartServiceW', 'DeleteService', 'ControlService',
  'CloseServiceHandle', 'QueryServiceConfigW', 'QueryServiceConfig2W', 'QueryServiceStatusEx', 'QueryServiceObjectSecurity',
  'ChangeServiceConfigW', 'ChangeServiceConfig2W'];
const DESCRIPTION = 1; const FAILURE_ACTIONS = 2; const PRESHUTDOWN = 7; // SERVICE_CONFIG_* levels
const STOPPED = 1; const STOP_PENDING = 3; const RUNNING = 4;
const sid = (value) => ({ kind: 'sid', value });
const roles = { management: sid('S-1-5-21-1-2-3-1001'), bot: sid('S-1-5-21-1-2-3-1002'), recovery: sid('S-1-5-21-1-2-3-1003'),
  daemon: sid('S-1-5-21-1-2-3-1004'), system: sid('S-1-5-18') };
const application = 'd'.repeat(64);
const marker = `gjc-remote:v1:${application}`;

test('the native sources read the Windows boot time in one place and take its bias out', () => {
  const [addon, lineage, observer] = ['addon.cc', 'windows-lineage.h', 'service-log-observer.inc']
    .map((name) => readFileSync(new URL(`../src/${name}`, import.meta.url), 'utf8').replaceAll('\r\n', '\n'));
  assert.deepEqual([addon, lineage, observer].map((source) => source.split('"NtQuerySystemInformation"').length - 1), [0, 1, 0]);
  assert.match(lineage, /OriginalBootTime\(value\.boot_time\.QuadPart, value\.boot_time_bias, original\)/);
});

// The real protect, setters, stop, planner and fingerprints over one in-memory
// service. This is not evidence for a real service manager.
test('native Windows service configuration and stop over an in-memory service manager', {
  skip: process.platform !== 'win32' || process.arch !== 'x64' ? 'requires the Windows x64 native toolchain' : false,
}, async (context) => {
  const build = mkdtempSync(join(tmpdir(), 'gjc-windows-service-'));
  // Windows cannot delete a loaded addon. Everything else is removed before the load.
  context.after(() => { try { rmSync(build, { recursive: true, force: true }); } catch { /* the loaded addon stays */ } });
  mkdirSync(join(build, 'src'));
  writeFileSync(join(build, 'src', 'fixture.cc'), '#include "windows-service-addon.cc"\n');
  writeFileSync(join(build, 'binding.gyp'), JSON.stringify({ targets: [{
    target_name: 'windows_service', sources: ['src/fixture.cc'], include_dirs: [dirname(fixture)],
    defines: ['NAPI_VERSION=8'], libraries: ['-ladvapi32'],
    msvs_settings: { VCCLCompilerTool: { AdditionalOptions: ['/std:c++17'], ExceptionHandling: 1 } },
  }] }));
  const built = spawnSync(process.execPath, [require.resolve('node-gyp/bin/node-gyp.js'), 'rebuild'], {
    cwd: build, encoding: 'utf8', timeout: 300_000, maxBuffer: 8 * 1024 * 1024,
  });
  assert.equal(built.error, undefined, built.error?.message);
  assert.equal(built.status, 0, `private service fixture build failed:\n${built.stdout}\n${built.stderr}`);
  const addon = join(build, 'windows_service.node');
  renameSync(join(build, 'build', 'Release', 'windows_service.node'), addon);
  for (const folder of ['build', 'src']) rmSync(join(build, folder), { recursive: true, force: true });
  const bytes = readFileSync(addon);
  assert.deepEqual(SERVICE_MANAGER.filter((name) => bytes.includes(`${name}\0`)), [],
    'the fixture must not be able to reach the real service manager');
  const native = require(addon);

  const call = (method, handle, ...args) => {
    const { configFingerprint, runtime } = native.query(handle);
    return native[method](handle, configFingerprint, runtime.fingerprint, ...args);
  };
  const refusal = (operation) => {
    try { operation(); } catch (error) { return [error.code, error.writes, error.ambiguous === true]; }
    return assert.fail('expected a refusal');
  };
  // Everything the controller does after CreateServiceW and before the trial.
  const published = (account = 'FIXTUREPC\\gjc-bot-svc') => {
    const handle = native.reset(roles, account);
    call('protect', handle, marker);
    call('setStartType', handle, 'demand');
    call('setFailureActions', handle, 'none');
    call('setFailureFlag', handle, false);
    return handle;
  };

  for (const account of ['FIXTUREPC\\gjc-bot-svc', '.\\gjc-bot-svc']) {
    await context.test(`a created and protected service of ${account} has exactly the planned trial configuration`, () => {
      const service = native.query(published(account));
      const planned = native.plan(roles, application, 'trial');
      for (const key of Object.keys(planned)) {
        if (!['component', 'serviceKey', 'runtimeFingerprint'].includes(key)) assert.deepEqual(service[key], planned[key], key);
      }
      assert.equal(windowsServiceConfigFingerprint(service), service.configFingerprint);
      assert.equal(service.preshutdownTimeout, 180_000);
      assert.equal(service.accountMatchesRole, true);
    });
  }

  await context.test('another account stays refused with its original name', () => {
    for (const account of ['.\\someone', 'OTHERPC\\gjc-bot-svc', '.\\', '\\gjc-bot-svc', '..\\gjc-bot-svc']) {
      const service = native.query(native.reset(roles, account));
      assert.deepEqual([service.accountMatchesRole, service.accountName], [false, account]);
    }
  });

  await context.test('protect reports how far it came and marks only a complete configuration', () => {
    assert.equal(call('protect', native.reset(roles, 'FIXTUREPC\\gjc-bot-svc'), marker).writes, 3);
    for (const [setup, expected, described] of [
      [{ refuseLevel: PRESHUTDOWN }, ['SERVICE_MANUAL_CLEANUP', 1, true], ''],
      [{ refuseLevel: DESCRIPTION }, ['SERVICE_MANUAL_CLEANUP', 2, true], ''],
      [{ ignoreLevel: PRESHUTDOWN }, ['SERVICE_MANUAL_CLEANUP', 3, true], marker],
    ]) {
      const handle = native.reset(roles, 'FIXTUREPC\\gjc-bot-svc');
      native.configure(setup, []);
      assert.deepEqual(refusal(() => call('protect', handle, marker)), expected);
      assert.equal(native.read().description, described);
    }
  });

  await context.test('one refused setter still reports no write when nothing changed', () => {
    const handle = published();
    native.configure({ refuseLevel: FAILURE_ACTIONS }, []);
    assert.deepEqual(refusal(() => call('setFailureActions', handle, 'restart-3x-10s')), ['SERVICE_IO_FAILED', 0, false]);
  });

  await context.test('restart actions can be set and cleared again', () => {
    const handle = published();
    const planned = native.plan(roles, application, 'trial');
    assert.equal(call('setFailureActions', handle, 'restart-3x-10s').writes, 1);
    assert.deepEqual([native.query(handle).failureActions.length, native.query(handle).failureResetPeriod], [4, 600]);
    // Recovery calculates this value for a service between two recorded configurations.
    for (const startType of ['auto', 'disabled', 'demand']) {
      call('setStartType', handle, startType);
      assert.equal(windowsServiceConfigFingerprint(native.query(handle)), native.query(handle).configFingerprint, startType);
    }
    assert.equal(call('setFailureActions', handle, 'none').writes, 1);
    for (const key of ['failureActions', 'failureResetPeriod', 'failurePolicy', 'configFingerprint']) {
      assert.deepEqual(native.query(handle)[key], planned[key], key);
    }
    // A reset period that stays behind is not a cleared policy.
    call('setFailureActions', handle, 'restart-3x-10s');
    native.configure({ keepResetPeriod: 1 }, []);
    assert.deepEqual(refusal(() => call('setFailureActions', handle, 'none')), ['SERVICE_MANUAL_CLEANUP', 1, true]);
  });

  await context.test('a corrected clock does not look like another boot', () => {
    // Measured on one computer: the clock was corrected by 10.7 seconds after the boot.
    const boot = 134414801635000000n;
    const identity = (correction) => native.bootIdentity(String(boot + correction), String(BigInt.asUintN(64, correction)));
    for (const correction of [107263144n, 0n, -50000000n]) assert.equal(identity(correction), `win32:${boot}`);
    assert.notEqual(native.bootIdentity(String(boot + 1n), '0'), `win32:${boot}`);
    for (const [time, bias] of [['0', '0'], ['-1', '0'], ['5', '5'], ['5', '6']]) assert.equal(native.bootIdentity(time, bias), null);
    assert.match(native.readBootId(), /^win32:[1-9][0-9]*$/);
    assert.equal(native.lineageBootId(), native.readBootId());
  });

  // The query before the request sees `before`, the query after it sees `after`.
  const stop = (setup, before, after) => {
    const handle = published();
    native.configure({ state: before, pid: 4242 }, []);
    const { configFingerprint, runtime } = native.query(handle);
    native.configure(setup, [before, after]);
    return () => native.stop(handle, configFingerprint, runtime.fingerprint);
  };
  await context.test('stop accepts an acknowledged request before the service reports it', () => {
    for (const [after, state] of [[RUNNING, 'running'], [STOP_PENDING, 'stop-pending'], [STOPPED, 'stopped']]) {
      const result = stop({}, RUNNING, after)();
      assert.deepEqual([result.runtime.state, result.writes, native.read().stops], [state, 1, 1]);
    }
  });
  await context.test('stop sends no second request to a service that is already stopping', () => {
    const result = stop({}, STOP_PENDING, STOP_PENDING)();
    assert.deepEqual([result.runtime.state, result.writes, native.read().stops], ['stop-pending', 0, 0]);
    assert.deepEqual(refusal(stop({}, STOP_PENDING, RUNNING)), ['SERVICE_MANUAL_CLEANUP', 0, true]);
  });
  await context.test('stop refuses a running service that is not the one it stopped', () => {
    assert.deepEqual(refusal(stop({ stopPid: 4343 }, RUNNING, RUNNING)), ['SERVICE_MANUAL_CLEANUP', 1, true]);
    assert.deepEqual(refusal(stop({ stopChangesConfig: 1 }, RUNNING, RUNNING)), ['SERVICE_MANUAL_CLEANUP', 1, true]);
    const ERROR_SERVICE_NOT_ACTIVE = 1062; const ERROR_ACCESS_DENIED = 5;
    assert.deepEqual(refusal(stop({ stopError: ERROR_SERVICE_NOT_ACTIVE }, RUNNING, RUNNING)), ['SERVICE_MANUAL_CLEANUP', 0, true]);
    assert.deepEqual(refusal(stop({ stopError: ERROR_ACCESS_DENIED }, RUNNING, RUNNING)), ['SERVICE_IO_FAILED', 0, false]);
    const START_PENDING = 2;
    assert.deepEqual(refusal(stop({}, RUNNING, START_PENDING)), ['SERVICE_MANUAL_CLEANUP', 1, true]);
  });
});
