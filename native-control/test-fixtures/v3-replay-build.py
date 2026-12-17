"""Build only the disposable Linux replay copy, never a deployment input."""
import os
from pathlib import Path
import stat
import subprocess
import sys


BASE = Path('/tmp/issue240-v3.dOLVdnYf')


def private_output(raw):
    path = Path(raw)
    if not path.is_absolute() or BASE not in path.parents or path.resolve(strict=True) != path:
        raise ValueError('expected an existing private trial output below the replay base')
    for part in (path, *path.parents):
        info = part.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 1000 or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError('unsafe replay directory')
        if part == BASE:
            break
    if any(path.iterdir()):
        raise ValueError('replay output must be empty')
    return path


def instrument(source):
    # Match the precise production decisions. In particular the immediate arm
    # still takes all install-session checks and early returns, not stock paths.
    edits = [
        ('\nnamespace {\n', '\n#include "v3-replay-metrics.inc"\n#include "v3-replay-os.inc"\n\nnamespace {\n'),
        ('  return exports;\n', '#include "v3-replay-observer.inc"\n  return exports;\n'),
        ('  if (sync == ServiceAclSync::InstallSession && created >= 0) {', '''  if (created >= 0 && profile == ServiceAclProfile::StagingDirectory) {
    if (sync == ServiceAclSync::InstallSession) ReplayInterior(created);
    else if (name == "candidate") ReplayOrigin(created);
    else if (name.size() > 12 && name.compare(name.size() - 12, 12, "-application") == 0)
      ReplayScratch(created);
  }
  if (sync == ServiceAclSync::InstallSession && created >= 0) {'''),
        ('  if (interior) handle->install_session = session;', '''  if (interior && !create) ReplayInterior(directory);
  if (interior) handle->install_session = session;'''),
        ('if (sync == ServiceAclSync::InstallSession) return ok;', '''if (sync == ServiceAclSync::InstallSession) {
      if (ok && ReplayImmediate() && ServiceProfileDirectory(profile) && fsync(fd) != 0) ok = false;
      return ok;
    }'''),
        ('(!interior && !FlushServiceStoreDirectory(parent->object))',
         '((!interior || ReplayImmediate()) && !FlushServiceStoreDirectory(parent->object))'),
    ]
    for before, after in edits:
        if source.count(before) != 1:
            raise ValueError('replay instrumentation source mismatch: ' + before)
        source = source.replace(before, after)
    return source


def main():
    if (sys.platform != 'linux' or os.uname().machine != 'x86_64' or
            os.getresuid() != (1000, 1000, 1000) or len(sys.argv) != 3 or
            sys.argv[2] not in ('control', 'deferred')):
        raise SystemExit('requires Linux x64 UID 1000, private output dir and control|deferred')
    os.umask(0o077)
    output = private_output(sys.argv[1])
    src = Path('native-control/src').resolve(strict=True)
    fixtures = src.parent / 'test-fixtures'
    include = Path(os.environ['npm_config_nodedir']) / 'include/node'
    if not include.is_absolute() or not (include / 'node_api.h').is_file():
        raise ValueError('expected local Node headers')
    with (output / 'addon.cc').open('x') as copy:
        copy.write(instrument((src / 'addon.cc').read_text()))
    # Lose the acknowledgement only after the real descriptor is retired.
    # Planning also retires ancestors, so qualify the fault by actual rename.
    location = 'service-artifact-location-linux.inc'
    text = (src / location).read_text()
    for statement, scenario in [
        ('const bool leaf_retired = file.Retire()', 'leaf-close'),
        ('const bool directory_retired = directory->object.Retire()', 'parent-close'),
    ]:
        if text.count(statement + ';') != 1:
            raise ValueError('location retirement instrumentation mismatch')
        text = text.replace(statement + ';', statement +
                            f' && !ReplayLoseClose("{scenario}");')
    with (output / location).open('x') as copy:
        copy.write(text)
    subprocess.run([
        '/usr/bin/g++', '-O2', '-std=c++17', '-fPIC', '-shared', '-DNAPI_VERSION=8',
        '-DGJC_INSTALL_SESSION_V3=1', '-DREPLAY_TEST_COPY=1',
        *(['-DREPLAY_CONTROL=1'] if sys.argv[2] == 'control' else []),
        '-I', str(include), '-I', str(fixtures), '-I', str(src),
        'addon.cc', '-lacl', '-o', 'controller.node',
    ], cwd=output, check=True, env={'PATH': '/usr/bin:/bin', 'TMPDIR': str(output)})


if __name__ == '__main__':
    main()
