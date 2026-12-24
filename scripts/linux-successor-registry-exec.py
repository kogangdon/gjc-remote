"""Validate systemd's one observer listener and exec the pinned G1 Node."""
import hashlib
import os
import re
import socket
import stat
import sys
from pathlib import Path

NODE = Path('/opt/gjc-first-install/g003-first-install-v1/controller/runtime/bin/node')
NODE_SHA256 = 'e9808148eec2028d0274b28cd495aa871c8d0b4982a1f600187664e903f98d0f'
ENTRYPOINT = Path('/opt/gjc-successor/management/scripts/start-linux-successor-registry.mjs')
LAUNCHER = Path('/opt/gjc-successor/management/scripts/linux-successor-registry-exec.py')
LISTENER = '/run/gjc-successor/retire/registry.sock'
CREDENTIAL_NAMES = {'daemon', 'ipc', 'transition', 'observer', 'plan'}


def require(value):
    if not value:
        raise ValueError('registry launcher')


def protected_path(path, directory=False):
    require(path.is_absolute() and path.resolve(strict=True) == path)
    current = Path('/')
    parts = path.parts[1:]
    for index, part in enumerate(parts):
        current = current / part
        entry = current.lstat()
        final = index == len(parts) - 1
        require(not stat.S_ISLNK(entry.st_mode) and entry.st_uid == 0 and entry.st_gid == 0 and
                not entry.st_mode & 0o7022)
        if final and directory:
            require(stat.S_ISDIR(entry.st_mode))
        elif final:
            require(stat.S_ISREG(entry.st_mode) and entry.st_nlink == 1 and not entry.st_mode & 0o222)
        else:
            require(stat.S_ISDIR(entry.st_mode))
    return path.lstat()


def pinned_node():
    protected_path(NODE)
    descriptor = os.open(NODE, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0))
    try:
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == 0 and before.st_gid == 0 and
                before.st_nlink == 1 and not before.st_mode & 0o7022 and before.st_mode & 0o111)
        digest = hashlib.sha256()
        while True:
            chunk = os.read(descriptor, 1 << 20)
            if not chunk:
                break
            digest.update(chunk)
        after = os.fstat(descriptor)
        current = NODE.lstat()
        require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) ==
                (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns, current.st_ctime_ns) and
                digest.hexdigest() == NODE_SHA256)
    finally:
        os.close(descriptor)


def credentials_directory():
    value = os.environ.get('CREDENTIALS_DIRECTORY', '')
    require(value.startswith('/run/credentials/') and '\x00' not in value and '\n' not in value and '\r' not in value)
    path = Path(value)
    require(path.resolve(strict=True) == path)
    current = Path('/')
    parts = path.parts[1:]
    for index, part in enumerate(parts):
        current = current / part
        entry = current.lstat()
        final = index == len(parts) - 1
        require(not stat.S_ISLNK(entry.st_mode) and not entry.st_mode & 0o022)
        if final:
            require(stat.S_ISDIR(entry.st_mode) and entry.st_uid in (0, 999))
        else:
            require(stat.S_ISDIR(entry.st_mode) and entry.st_uid == 0)
    require(os.access(path, os.R_OK | os.X_OK))
    names = set(os.listdir(path))
    require(names == CREDENTIAL_NAMES)
    for name in CREDENTIAL_NAMES:
        entry = (path / name).lstat()
        require(stat.S_ISREG(entry.st_mode) and entry.st_nlink == 1 and not entry.st_mode & 0o077 and
                os.access(path / name, os.R_OK))
    return str(path)


def activated_listener():
    require(os.environ.get('LISTEN_PID') == str(os.getpid()) and os.environ.get('LISTEN_FDS') == '1' and
            os.environ.get('LISTEN_FDNAMES') == 'observer')
    # listdir briefly opens its own directory descriptor. Only the descriptors
    # that are still open after enumeration can be inherited across exec.
    inherited = set()
    for fd in os.listdir('/proc/self/fd'):
        try:
            os.readlink('/proc/self/fd/' + fd)
        except FileNotFoundError:
            continue
        inherited.add(fd)
    require(inherited == {'0', '1', '2', '3'})
    descriptor = 3
    handle = socket.socket(family=socket.AF_UNIX, type=socket.SOCK_STREAM, fileno=descriptor)
    try:
        require(handle.family == socket.AF_UNIX and handle.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM and
                handle.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1 and handle.getsockname() == LISTENER)
        before = os.fstat(descriptor)
        through_proc = os.stat('/proc/self/fd/3')
        target = os.readlink('/proc/self/fd/3')
        info = Path('/proc/self/fdinfo/3').read_text(encoding='ascii')
        flags = re.search(r'^flags:\s+([0-7]+)$', info, re.MULTILINE)
        inode = re.search(r'^ino:\s+([0-9]+)$', info, re.MULTILINE)
        require(stat.S_ISSOCK(before.st_mode) and (before.st_dev, before.st_ino) ==
                (through_proc.st_dev, through_proc.st_ino) and target == f'socket:[{before.st_ino}]' and
                flags is not None and (int(flags.group(1), 8) & os.O_ACCMODE) == os.O_RDWR and
                inode is not None and int(inode.group(1)) == before.st_ino)
        os.set_inheritable(descriptor, True)
        return handle.detach()
    except BaseException:
        handle.detach()
        raise


def main():
    require(len(sys.argv) == 1 and sys.flags.isolated == 1 and sys.flags.no_site == 1 and
            sys.platform == 'linux' and os.uname().machine == 'x86_64' and
            os.getresuid() == (999, 999, 999) and os.getresgid() == (989, 989, 989) and
            set(os.getgroups()).issubset({989}))
    protected_path(LAUNCHER)
    protected_path(ENTRYPOINT)
    credentials = credentials_directory()
    pinned_node()
    activated_listener()
    environment = {
        'PATH': '/usr/bin:/bin',
        'HOME': '/nonexistent',
        'LANG': 'C',
        'LC_ALL': 'C',
        'TZ': 'UTC',
        'CREDENTIALS_DIRECTORY': credentials,
        'LISTEN_PID': str(os.getpid()),
        'LISTEN_FDS': '1',
        'LISTEN_FDNAMES': 'observer',
    }
    os.execve(NODE, [str(NODE), str(ENTRYPOINT)], environment)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        sys.exit('LINUX_SUCCESSOR_REGISTRY_REFUSED')
