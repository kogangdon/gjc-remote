import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { linkSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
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

  // The access lists below were measured for the daemon service with the real SDK.
  const SESSION = 'S-1-5-5-0-293571';
  const lists = (daemon) => ({
    byToken: `D:(A;;FA;;;${daemon})(A;;FA;;;SY)(A;;0x1200a9;;;${SESSION})`,
    bySdk: `D:P(A;OICI;FA;;;${daemon})`,
    fileBySdk: `D:P(A;;FA;;;${daemon})`,
    both: `D:(A;;FA;;;${daemon})(A;;FA;;;SY)(A;;0x1200a9;;;${SESSION})(A;OICIID;FA;;;${daemon})`,
    inherited: `D:(A;ID;FA;;;${daemon})`,
  });

  await context.test('only the lists that the daemon and its SDK make are accepted for daemon state', () => {
    const me = start.user;
    const other = 'S-1-5-21-1-2-3-1002';
    const folder = join(build, 'list-folder');
    const file = join(build, 'list-file');
    mkdirSync(folder);
    writeFileSync(file, 'x');
    const accepted = (path, sddl, daemon = me) => native.daemonList(path, `O:${me}${sddl}`, daemon);
    const { byToken, bySdk, fileBySdk, both, inherited } = lists(me);
    assert.equal(accepted(folder, bySdk), 'private');
    for (const [path, sddl] of [[folder, byToken], [folder, both], [file, byToken], [file, fileBySdk], [file, inherited],
      // The order of the entries has no meaning.
      [folder, `D:(A;OICIID;FA;;;${me})(A;;0x1200a9;;;${SESSION})(A;;FA;;;SY)(A;;FA;;;${me})`]]) {
      assert.equal(accepted(path, sddl), 'child', sddl);
    }
    // The SDK would replace every other list of the profile root. Windows reports a list as
    // protected unless it is marked as inheriting, so the first one carries that mark.
    for (const sddl of [`D:ARAI(A;OICI;FA;;;${me})`, `D:P(A;;FA;;;${me})`, `D:P(A;OI;FA;;;${me})`, `D:P(A;OICI;FA;;;${me})(A;;FA;;;SY)`]) {
      assert.notEqual(accepted(folder, sddl), 'private', sddl);
    }
    for (const [name, sddl] of Object.entries({
      'no list': 'D:NO_ACCESS_CONTROL', 'an empty list': 'D:P', 'no entry of the daemon': 'D:P(A;;FA;;;SY)',
      'another account': `${fileBySdk}(A;;FR;;;${other})`, everyone: `${fileBySdk}(A;;FR;;;WD)`, administrators: `${fileBySdk}(A;;FA;;;BA)`,
      // Only the type of the entry differs from an accepted list.
      'a denied right': `D:P(D;;FA;;;SY)(A;;FA;;;${me})`,
      // Windows joins entries that are fully equal, so these differ in their flags.
      'two direct entries': `D:P(A;;FA;;;${me})(A;OICI;FA;;;${me})`,
      'two inherited entries': `D:(A;ID;FA;;;${me})(A;OICIID;FA;;;${me})`, 'fewer rights of the daemon': `D:P(A;;0x1201ff;;;${me})`,
      'an entry for children only': `D:P(A;OICIIO;FA;;;${me})`, 'a session that writes': `${fileBySdk}(A;;0x1201bf;;;${SESSION})`,
      'an inheriting session': `${fileBySdk}(A;OICI;0x1200a9;;;${SESSION})`, 'two sessions': `${byToken}(A;;0x1200a9;;;S-1-5-5-0-7)`,
      'no logon session': `${fileBySdk}(A;;0x1200a9;;;S-1-5-5)`,
    })) assert.equal(accepted(folder, sddl), 'refused', name);
    // The right lists for the daemon, but the object belongs to another account.
    for (const sddl of [lists(other).bySdk, lists(other).byToken]) assert.equal(accepted(folder, sddl, other), 'refused');
  });

  await context.test('state of the daemon is read with a privilege that ends with the call', { skip: elevated }, () => {
    const own = { ...roles, management: sid(start.user) };
    const [daemon, bot] = [roles.daemon.value, roles.bot.value];
    const state = join(realpathSync.native(build), 'state');
    const work = join(state, 'work');
    const moving = join(state, 'moving');
    const session = '.gjc-remote-session/one';
    const path = (relative) => join(work, ...relative.split('/'));
    const retained = (owner) => `O:${owner}D:P(A;;0x1201ff;;;${start.user})(A;;0x1200a9;;;${roles.recovery.value})(A;;0x1201ff;;;${owner})(A;;0x1200a9;;;SY)`;
    const { byToken, bySdk, fileBySdk, both, inherited } = lists(daemon);
    const header = '{"type":"session","version":5}';
    mkdirSync(path(`${session}/local`), { recursive: true });
    writeFileSync(path(`${session}.jsonl`), `${header}\n{"secret":1}\n`);
    writeFileSync(path(`${session}/0.bash.log`), 'output');
    writeFileSync(path(`${session}/local/results.jsonl`), '{}\n');
    const objects = [[`${session}/local/results.jsonl`, inherited], [`${session}/local`, both], [`${session}/0.bash.log`, fileBySdk],
      [`${session}.jsonl`, fileBySdk], [session, bySdk], ['.gjc-remote-session', byToken]];
    const close = (owner = daemon) => {
      for (const [relative, sddl] of objects) native.give(path(relative), `O:${owner}${sddl.replaceAll(daemon, owner)}`);
      native.give(work, retained(owner));
    };
    const within = (root, profile, act) => {
      const { handle } = native.openRoot(root, profile, own);
      try { return act((relative, mode, maximum = 0) => native.readObject(handle, relative, mode, maximum)); } finally { native.closeRoot(handle); }
    };
    const denied = { code: 'SERVICE_ACCESS_DENIED', ambiguous: false, writes: 0 };
    try {
      close();
      assert.equal(native.plainError('file', path(`${session}.jsonl`)), ERROR_DENIED);
      within(work, 'retained-state', (read) => {
        const names = (relative) => read(relative, 'directory').entries.map(({ name, kind, identity }) => [name, kind, identity.owner, identity.profile]);
        const [folder, file] = ['service-daemon-retained-directory', 'service-daemon-retained-file'];
        assert.deepEqual(names(''), [['.gjc-remote-session', 'directory', daemon, folder]]);
        assert.deepEqual(names('.gjc-remote-session'), [['one', 'directory', daemon, folder], ['one.jsonl', 'file', daemon, file]]);
        assert.deepEqual(names(session), [['0.bash.log', 'file', daemon, file], ['local', 'directory', daemon, folder]]);
        assert.deepEqual(names(`${session}/local`), [['results.jsonl', 'file', daemon, file]]);
        assert.equal(read(`${session}.jsonl`, 'facts').bytes, null);
        assert.equal(read(`${session}.jsonl`, 'first-line', 1024).bytes.toString(), `${header}\n`);
        assert.equal(read(`${session}/0.bash.log`, 'bytes', 1024).bytes.toString(), 'output');
        assert.equal(read(`${session}/missing`, 'facts').kind, 'absent');
        clean('after the reads');

        // One child that somebody else can read refuses the folder that lists it.
        native.give(path(`${session}/0.bash.log`), `O:${daemon}${fileBySdk}(A;;FR;;;WD)`);
        assert.throws(() => read(session, 'directory'), denied);
        assert.throws(() => read(`${session}/0.bash.log`, 'bytes', 1024), denied);
        native.give(path(`${session}/0.bash.log`), `O:${bot}${fileBySdk}`);
        assert.throws(() => read(session, 'directory'), denied);
        // Both names share one list, so it is opened to make the second name and to remove it.
        const shared = `O:${daemon}D:P(A;;FA;;;${daemon})(A;;FA;;;${start.user})`;
        native.give(path(`${session}/0.bash.log`), shared);
        linkSync(path(`${session}/0.bash.log`), join(state, 'second-name'));
        native.give(path(`${session}/0.bash.log`), `O:${daemon}${fileBySdk}`);
        assert.throws(() => read(`${session}/0.bash.log`, 'bytes', 1024), denied);
        native.give(path(`${session}/0.bash.log`), shared);
        rmSync(join(state, 'second-name'));
        native.give(path(`${session}/0.bash.log`), `O:${daemon}${fileBySdk}`);
        assert.equal(read(`${session}/0.bash.log`, 'bytes', 1024).bytes.toString(), 'output');
        // A file that is being removed is a change, so the caller may try again.
        native.give(path(`${session}/0.bash.log`), shared);
        native.holdDeleted(path(`${session}/0.bash.log`));
        try { assert.throws(() => read(session, 'directory'), { code: 'SERVICE_STALE', writes: 0 }); } finally { native.releaseDeleted(); }
        clean('after the refusals');
      });

      // Changes at the worst moment. The management account may list this root.
      const stale = { code: 'SERVICE_STALE', writes: 0 };
      mkdirSync(moving);
      for (const name of ['changed', 'gone', 'pending']) {
        writeFileSync(join(moving, name), 'x');
        native.give(join(moving, name), `O:${daemon}${fileBySdk}`);
      }
      native.give(moving, retained(daemon));
      within(moving, 'retained-state', (read) => {
        // Removed after the refused open and before the one with the privilege.
        native.arm(join(moving, 'gone'), '', 'before', 0);
        assert.equal(read('gone', 'facts').kind, 'absent');
        // Marked for removal after it was opened.
        native.arm(join(moving, 'pending'), '', 'after', 0);
        assert.throws(() => read('pending', 'facts'), stale);
        // Another accepted list between the read and the last check by name.
        native.arm(join(moving, 'changed'), byToken, 'before', 1);
        assert.throws(() => read('changed', 'bytes', 64), stale);
        assert.equal(native.armed(), false);
        assert.equal(read('changed', 'bytes', 64).bytes.toString(), 'x');
        symlinkSync(build, join(moving, 'link'), 'junction');
        assert.throws(() => read('', 'directory'), stale);
        clean('after the changes');
      });

      // Below a bot root and for other root types every list stays exact. The children are
      // the ones that a daemon root accepts, so only the root decides.
      objects.splice(objects.findIndex(([relative]) => relative.endsWith('0.bash.log')), 1);
      close();
      const refusesChild = (profile) => within(work, profile, (read) => assert.throws(() => read('.gjc-remote-session', 'directory'), denied, profile));
      native.give(work, retained(bot));
      refusesChild('retained-state');
      native.give(work, `O:${start.user}D:P(A;;0x1201ff;;;${start.user})(A;;0x1200a9;;;${roles.recovery.value})(A;;0x1200a9;;;${daemon})(A;;0x1200a9;;;SY)`);
      for (const profile of ['config', 'sdk-install']) refusesChild(profile);
      close(bot);
      refusesChild('retained-state');
      close();
      const unprivileged = alone(`native.privileges('remove'); const { handle } = native.openRoot(${JSON.stringify(work)}, 'retained-state', ${JSON.stringify(own)});
        console.log(JSON.stringify([['', 'directory', 0], ['.gjc-remote-session', 'directory', 0], ['${session}.jsonl', 'facts', 0], ['${session}.jsonl', 'bytes', 64]]
          .map((read) => code(() => native.readObject(handle, ...read)))));`);
      assert.equal(unprivileged.status, 0, unprivileged.stderr);
      assert.deepEqual(JSON.parse(unprivileged.stdout), Array(4).fill('SERVICE_ACCESS_DENIED'));
      // Here the folder admits the management account, so the open of the file itself is refused.
      const file = alone(`native.privileges('remove'); const { handle } = native.openRoot(${JSON.stringify(moving)}, 'retained-state', ${JSON.stringify(own)});
        console.log(JSON.stringify([['changed', 'facts', 0], ['changed', 'bytes', 64]].map((read) => code(() => native.readObject(handle, ...read)))));`);
      assert.equal(file.status, 0, file.stderr);
      assert.deepEqual(JSON.parse(file.stdout), Array(2).fill('SERVICE_ACCESS_DENIED'));
      for (const profile of ['config', 'sdk-install', 'sdk-profile']) assert.throws(() => native.openRoot(work, profile, own), denied);
      // Neither list of a child makes a root.
      for (const sddl of [byToken, bySdk]) {
        native.give(work, `O:${daemon}${sddl}`);
        assert.throws(() => native.openRoot(work, 'retained-state', own), denied);
      }

      const profile = join(state, 'profile');
      mkdirSync(profile);
      writeFileSync(join(profile, 'agent.db'), 'credential');
      const root = 'service-daemon-private-directory';
      native.give(profile, `O:${daemon}${bySdk}`);
      assert.equal(native.pathAcl(profile, root, own), true);
      const { handle, rootIdentity } = native.openRoot(profile, 'sdk-profile', own);
      try {
        assert.deepEqual([rootIdentity.profile, rootIdentity.owner], [root, daemon]);
        // What is in the profile is never read.
        for (const [relative, mode, maximum] of [['', 'directory', 0], ['agent.db', 'facts', 0], ['agent.db', 'bytes', 64]]) {
          assert.throws(() => native.readObject(handle, relative, mode, maximum), { code: 'SERVICE_UNSUPPORTED', writes: 0 });
        }
      } finally { native.closeRoot(handle); }
      clean('after the profile');
      for (const sddl of [`O:${daemon}${byToken}`, `O:${daemon}${bySdk}(A;;FR;;;${start.user})`, `O:${bot}${bySdk}`, retained(daemon)]) {
        native.give(profile, sddl);
        assert.equal(native.pathAcl(profile, root, own), false, sddl);
        assert.throws(() => native.openRoot(profile, 'sdk-profile', own), denied, sddl);
      }
      native.give(profile, `O:${daemon}${bySdk}`);
      const { status, stdout, stderr } = alone(`native.privileges('remove'); const own = ${JSON.stringify(own)};
        console.log(JSON.stringify([native.pathAcl(${JSON.stringify(profile)}, '${root}', own), code(() => native.openRoot(${JSON.stringify(profile)}, 'sdk-profile', own))]));`);
      assert.equal(status, 0, stderr);
      assert.deepEqual(JSON.parse(stdout), [false, 'SERVICE_ACCESS_DENIED']);
    } finally {
      for (const target of [join(state, 'profile'), moving, ...['changed', 'gone', 'pending'].map((name) => join(moving, name)), work, ...objects.map(([relative]) => path(relative)).reverse()]) {
        try { native.give(target, `O:${start.user}D:(A;OICI;FA;;;WD)`); } catch { /* the first error counts */ }
      }
    }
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
