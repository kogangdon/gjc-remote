import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { linkSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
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

  // Real processes and files of this test. Shawl and its application run under another
  // account, and neither its processes nor its log files admit an administrator.
  const ERROR_DENIED = 5;
  // Ends by itself, so that a failed test leaves no process that nobody can open.
  const idle = `"${process.execPath}" -e "setTimeout(() => {}, 60000)"`;
  const start = native.privileges('disable');
  const clean = (name) => {
    const { impersonating, debug, backup } = native.privileges('read');
    assert.deepEqual([impersonating, debug, backup], [false, start.debug, start.backup], name);
  };
  const elevated = start.held ? false : 'requires an elevated token with SeDebugPrivilege and SeBackupPrivilege';
  // CI is the regular place where these tests run, so there they must not be left out silently.
  if (process.env.GITHUB_ACTIONS === 'true') assert.equal(elevated, false);
  // Runs in a process of its own, because it changes or ends the process.
  const alone = (source) => spawnSync(process.execPath, ['-e',
    `const native = require(${JSON.stringify(addon)}); const code = (act) => { try { return act(); } catch (error) { return error.code; } }; ${source}`],
  { encoding: 'utf8', timeout: 60_000 });

  await context.test('only processes of the service account that are younger than their parent belong to a service', () => {
    const tree = [10, 1, 100, 20, 10, 101, 30, 20, 101];
    assert.equal(native.belong(tree, ['bot', 'bot', 'bot'], 'bot'), true);
    for (const owners of [['bot', 'user', 'bot'], ['bot', 'bot', 'user']]) assert.equal(native.belong(tree, owners, 'bot'), false);
    // The parent had this ID before the service got it.
    assert.equal(native.belong([10, 1, 100, 20, 10, 99], ['bot', 'bot'], 'bot'), false);
    assert.equal(native.belong([10, 1, 100, 20, 11, 101], ['bot', 'bot'], 'bot'), false);
  });

  await context.test('a process that started before its parent refuses the whole tree', async () => {
    const child = spawn(process.execPath, ['-e', 'console.log(1); setInterval(() => {}, 1000)'], { stdio: ['ignore', 'pipe', 'ignore'] });
    try {
      await once(child.stdout, 'data');
      const facts = native.processFacts(child.pid);
      const tree = () => native.processTree(child.pid, facts.startTime, facts.executable, facts.owner);
      assert.equal(tree().processes[0].pid, child.pid);
      // As if the child had got the ID of a process that had started this one and ended.
      native.pretendParent(process.pid, child.pid);
      assert.throws(tree, { code: 'SERVICE_TREE_AMBIGUOUS', writes: 0 });
    } finally {
      native.pretendParent(0, 0);
      child.kill();
    }
  });

  await context.test('without the privileges the plan of a service is refused', () => {
    const own = { ...roles, management: sid(start.user) };
    const { status, stdout, stderr } = alone(`native.privileges('remove');
      console.log(code(() => native.planResource('GJCRemoteBot', 'bot', {}, '${application}', 'trial', ${JSON.stringify(own)})));`);
    assert.equal(status, 0, stderr);
    assert.equal(stdout.trim(), 'SERVICE_ACCESS_DENIED');
  });

  await context.test('a log file that is being deleted is read again later', () => {
    const logs = join(build, 'deleted');
    mkdirSync(logs);
    const base = 'gjc-remote-bot-child';
    writeFileSync(join(logs, `${base}_rCURRENT.log`), 'one line\n');
    native.holdDeleted(join(logs, `${base}_rCURRENT.log`));
    try {
      assert.deepEqual(native.readLog(logs, base, roles.bot.value), { status: 'retry', text: '' });
    } finally { native.releaseDeleted(); }
  });

  await context.test('without the privileges a closed process is refused as denied, not as ambiguous', () => {
    const { status, stdout, stderr } = alone(`const { held } = native.privileges('remove');
      const pid = native.startClosed(${JSON.stringify(idle)});
      try {
        const plain = native.plainError('process', String(pid)); const read = code(() => native.processFacts(pid));
        const tree = code(() => native.processTree(pid, '1', 'x', 'x'));
        console.log(JSON.stringify([held, plain, read, tree, native.privileges('read').impersonating]));
      } finally { native.endClosed(false); }`);
    assert.equal(status, 0, stderr);
    assert.deepEqual(JSON.parse(stdout), [false, ERROR_DENIED, 'SERVICE_ACCESS_DENIED', 'SERVICE_ACCESS_DENIED', false]);
  });

  await context.test('without the privileges a closed log file is refused', () => {
    const logs = join(build, 'refused');
    mkdirSync(logs);
    const base = 'gjc-remote-bot-child';
    const file = join(logs, `${base}_rCURRENT.log`);
    writeFileSync(file, 'one line\n');
    native.restrict(file, `O:${start.user}D:P(A;;FA;;;SY)`);
    try {
      const { status, stdout, stderr } = alone(`native.privileges('remove');
        console.log(JSON.stringify([native.plainError('file', ${JSON.stringify(file)}), native.readLog(${JSON.stringify(logs)}, '${base}', '${start.user}')]));`);
      assert.equal(status, 0, stderr);
      assert.deepEqual(JSON.parse(stdout), [ERROR_DENIED, { status: 'denied', text: '' }]);
    } finally {
      native.restrict(file, 'D:P(A;;FA;;;WD)');
      rmSync(file);
    }
  });

  await context.test('a closed process is read with a privilege that ends with the call', { skip: elevated }, () => {
    const pid = native.startClosed(idle);
    try {
      assert.equal(native.plainError('process', String(pid)), ERROR_DENIED);
      const facts = native.processFacts(pid);
      assert.deepEqual([facts.pid, facts.parentPid, facts.owner], [pid, process.pid, start.user]);
      // Windows can add a console host between the two reads of the tree.
      let tree = null;
      for (const until = Date.now() + 20_000; tree === null;) {
        try { tree = native.processTree(pid, facts.startTime, facts.executable, facts.owner); } catch (error) {
          if (error.code !== 'SERVICE_TREE_AMBIGUOUS' || Date.now() > until) throw error;
        }
      }
      assert.equal(tree.processes[0].pid, pid);
      clean('after the reads');
      assert.equal(native.plainError('process', String(pid)), ERROR_DENIED);
      // One failed attempt to give the privilege back is repeated, and the answer is not used.
      native.failReverts(1);
      assert.throws(() => native.processFacts(pid), { code: 'SERVICE_ACCESS_DENIED', writes: 0 });
      native.failReverts(1);
      assert.throws(() => native.processTree(pid, facts.startTime, facts.executable, facts.owner),
        { code: 'SERVICE_ACCESS_DENIED', writes: 0, ambiguous: false });
      clean('after a repeated end');
    } finally { native.endClosed(true); }
    // The process has ended, but a handle to it is still open.
    assert.equal(native.processFacts(pid), null);
    native.endClosed(false);
    assert.equal(native.processFacts(pid), null);
  });

  await context.test('a process that cannot give the privilege back ends at once', { skip: elevated }, () => {
    const { status, stdout } = alone(`native.privileges('disable'); const pid = native.startClosed(${JSON.stringify('cmd.exe /c ping -n 6 127.0.0.1')});
      native.failReverts(2); console.log('before'); code(() => native.processFacts(pid)); console.log('after');`);
    const ERROR_CANNOT_IMPERSONATE = 1368;
    assert.deepEqual([status, stdout.trim()], [ERROR_CANNOT_IMPERSONATE, 'before']);
  });

  await context.test('a closed log file is read only if it belongs to the account of the service', { skip: elevated }, () => {
    const logs = join(build, 'logs');
    mkdirSync(logs);
    const base = 'gjc-remote-bot-child';
    const file = join(logs, `${base}_rCURRENT.log`);
    const administrators = 'S-1-5-32-544';
    const closed = (owner) => native.restrict(file, `O:${owner}D:P(A;;FA;;;SY)`);
    const remove = () => { native.restrict(file, 'D:P(A;;FA;;;WD)'); rmSync(file); };
    writeFileSync(file, 'one line\n');
    // A file that is open to this account needs no privilege and no owner.
    assert.deepEqual(native.readLog(logs, base, roles.bot.value), { status: 'ok', text: 'one line\n' });
    closed(start.user);
    assert.equal(native.plainError('file', file), ERROR_DENIED);
    assert.deepEqual(native.readLog(logs, base, start.user), { status: 'ok', text: 'one line\n' });
    clean('after the log');
    assert.deepEqual(native.readLog(logs, base, roles.bot.value), { status: 'denied', text: '' });
    // The closed file does not let this account change its owner, so a new one is needed.
    remove();
    writeFileSync(file, 'one line\n');
    closed(administrators);
    assert.equal(native.plainError('file', file), ERROR_DENIED);
    assert.deepEqual(native.readLog(logs, base, start.user), { status: 'denied', text: '' });
    remove();

    // A second name could be a file from somewhere else.
    writeFileSync(join(logs, 'other'), 'other\n');
    linkSync(join(logs, 'other'), file);
    closed(start.user);
    assert.deepEqual(native.readLog(logs, base, start.user), { status: 'denied', text: '' });
    remove();
    symlinkSync(join(logs, 'other'), file);
    closed(start.user);
    assert.deepEqual(native.readLog(logs, base, start.user), { status: 'failed', text: '' });
    remove();
    clean('after the refusals');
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
