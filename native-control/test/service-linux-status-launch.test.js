import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, open, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const source = fileURLToPath(new URL('../test-fixtures/service-linux-status-launch.c', import.meta.url));
const linux = { skip: process.platform !== 'linux' || process.getuid() === 0 || process.geteuid() === 0
  ? 'requires nonroot Linux' : false };

// Exercise the actual helpers without installing anything, changing IDs or
// adding a caller-controlled test mode to the deployed executable.
const harness = String.raw`
#define main launcher_main
#include "service-linux-status-launch.c"
#undef main
#include <assert.h>

static bool credentials(const char *uids, const char *cap) {
    char text[512];
    int size = snprintf(text, sizeof(text),
        "Uid:\t%s\nGid:\t1000\t1000\t1000\t1000\n"
        "CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\n"
        "CapEff:\t%s\nCapAmb:\t0000000000000000\n", uids, cap);
    assert(size > 0 && size < (int)sizeof(text));
    FILE *status = fmemopen(text, size, "r");
    assert(status);
    bool ok = valid_credentials(status);
    assert(!fclose(status));
    return ok;
}

static void after_exec(const char *file) {
    assert(prctl(PR_GET_NO_NEW_PRIVS, 0L, 0L, 0L, 0L) == 1);
    assert(open("/proc/self/comm", O_WRONLY) == -1 && errno == EACCES);
    assert(open(file, O_WRONLY) == -1 && errno == EACCES);
    assert(truncate(file, 0) == -1 && errno == EACCES);
    assert(unlink(file) == -1 && errno == EACCES);
    char child[4096];
    int size = snprintf(child, sizeof(child), "%s.new", file);
    assert(size > 0 && size < (int)sizeof(child));
    assert(open(child, O_CREAT | O_WRONLY, 0600) == -1 && errno == EACCES);
    assert(mkdir(child, 0700) == -1 && errno == EACCES);
    int fd = open(file, O_RDONLY);
    assert(fd >= 0 && !close(fd));
    fd = open("/dev/null", O_WRONLY);
    assert(fd >= 0 && write(fd, "x", 1) == 1 && !close(fd));
    // An already-denied probe must not be counted as fresh confinement.
    assert(!confine());
    for (int i = 0; i < 5; ++i) assert(environ[i]);
    assert(!environ[5]);
    for (int i = 0; i < 5; ++i) puts(environ[i]);
}

int main(int argc, char **argv) {
    assert(argc == 3);
    const char *file = argv[2];
    if (!strcmp(argv[1], "after")) {
        after_exec(file);
        return 0;
    }
    if (!strcmp(argv[1], "io")) return prepare_io() ? 0 : 1;
    const char *zero = "0000000000000000";
    assert(credentials("1000\t1000\t1000\t1000", zero));
    assert(!credentials("0\t0\t0\t0", zero));
    assert(!credentials("1000\t1000\t1000\t0", zero));
    assert(!credentials("1000\t1000\t1000\t1000", "0000000000000001"));
    assert(!protected_launcher());
    int fd = open(file, O_WRONLY);
    assert(fd >= 3 && write(fd, "x", 1) == 1);
    assert(prepare_io());
    assert(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
    char cwd[2];
    assert(getcwd(cwd, sizeof(cwd)) && !strcmp(cwd, "/"));
    assert(clean_environment());
    assert(confine());
    execl("/proc/self/exe", "probe", "after", file, (char *)NULL);
    return 2;
}
`;

test('G004 launcher refuses alternate requests, unsafe I/O and unconstrained execution', linux, async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'gjc-status-launch-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const launcher = join(root, 'gjc-remote-service');
  const probe = join(root, 'probe');
  const file = join(root, 'writable');
  const run = (command, args, options = {}) => spawnSync(command, args, {
    cwd: root, env: { PATH: '/usr/bin:/bin', LANG: 'C', TMPDIR: root },
    encoding: 'utf8', timeout: 15000, ...options,
  });
  const expect = (result, status) => {
    assert.ifError(result.error);
    assert.equal(result.status, status, result.stderr || result.signal || 'unexpected exit');
  };
  const flags = ['-std=c17', '-O2', '-Wall', '-Wextra', '-Werror'];
  expect(run('/usr/bin/gcc', [...flags, source, '-o', launcher]), 0);
  expect(run('/usr/bin/gcc', [...flags, '-iquote', fileURLToPath(new URL('../test-fixtures/', import.meta.url)),
    '-x', 'c', '-', '-o', probe], { input: harness }), 0);
  const argv0 = 'gjc-remote-service';
  for (const args of [[], ['start'], ['STATUS'], ['status', '--help']]) {
    expect(run(launcher, args, { argv0 }), 64);
  }
  expect(run(launcher, ['status'], { argv0: 'other' }), 64);
  expect(run(launcher, ['status'], { argv0 }), 1);
  expect(run(launcher, ['status'], { argv0: `/opt/gjc-status-dwait-v1/bin/${argv0}` }), 64);
  expect(run(launcher, ['status'], { argv0: `/opt/gjc-stopped-dwait-v1/bin/${argv0}` }), 64);
  expect(run(launcher, ['status'], { argv0: `/opt/gjc-running-dwait-v1/bin/${argv0}` }), 1);

  await writeFile(file, 'abc');
  const handle = await open(file, 'r+');
  try {
    for (const index of [0, 1, 2]) {
      const stdio = ['pipe', 'pipe', 'pipe'];
      stdio[index] = handle.fd;
      expect(run(probe, ['io', file], { stdio }), 1);
    }
    expect(run(probe, ['io', file], { stdio: ['pipe', 'pipe', 'ignore'] }), 0);
  } finally {
    await handle.close();
  }
  const result = run(probe, ['confine', file], { env: {
    PATH: root, HOME: root, NODE_OPTIONS: '--inspect', CALLER_SECRET: 'discard',
  } });
  expect(result, 0);
  assert.deepEqual(result.stdout.trimEnd().split('\n').sort(), [
    'HOME=/nonexistent', 'LANG=C', 'LC_ALL=C',
    'PATH=/opt/gjc-running-dwait-v1/controller/runtime/bin:/opt/gjc-running-dwait-v1/controller/node_modules/.bin',
    'TZ=UTC',
  ]);
  assert.equal(await readFile(file, 'utf8'), 'xbc');
});
