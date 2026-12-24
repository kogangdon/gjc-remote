"""Read-only administrator check in PID 1's network namespace, not the registry's.

The trusted administrator must compare the returned facts with the independently
retained boot, registry and listener pins before permitting any operation.
"""
import json
import os
import re
import socket
import stat
import struct
import subprocess
import sys
from pathlib import Path


UNIT = 'gjc-first-install-registry.service'
PARENT = Path('/run/gjc-successor/retire')
ENDPOINT = PARENT / 'registry.sock'
U32 = (1 << 32) - 1


def require(value):
    if not value:
        raise ValueError('listener identity')


def diagnostic(inode, address, node):
    # SOCK_DIAG_BY_FAMILY / UNIX_DIAG_NAME | UNIX_DIAG_VFS. Neither inode
    # may be narrowed to fit the kernel's 32-bit diagnostic fields.
    require(0 < inode <= U32 and 0 < node.st_ino <= U32)
    query = struct.pack('=BBHIIIII', socket.AF_UNIX, 0, 0, U32, inode, 3, U32, U32)
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 4) as diag:
        diag.settimeout(2)
        diag.bind((0, 0))
        diag.sendto(struct.pack('=IHHII', 16 + len(query), 20, 1, 1, 0) + query, (0, 0))
        raw, _, flags, sender = diag.recvmsg(4096)
        require(sender == (0, 0) and flags == 0 and len(raw) >= 32)
        size, kind, options, sequence, port = struct.unpack_from('=IHHII', raw)
        require(size == len(raw) and kind == 20 and options == 0 and sequence == 1 and port == diag.getsockname()[0])
    family, sock_type, state, _, actual = struct.unpack_from('=BBBBI', raw, 16)
    require((family, sock_type, state, actual) == (socket.AF_UNIX, socket.SOCK_STREAM, 10, inode))
    attrs = {}
    offset = 32
    while offset < size:
        length, key = struct.unpack_from('=HH', raw, offset)
        require(length >= 4 and offset + length <= size and key not in attrs)
        attrs[key] = raw[offset + 4:offset + length]
        offset += (length + 3) & ~3
    require(offset == size and attrs[0] == os.fsencode(address) + b'\0')
    file_ino, device = struct.unpack('=II', attrs[1])
    require((file_ino, device >> 20, device & 0xfffff) ==
            (node.st_ino, os.major(node.st_dev), os.minor(node.st_dev)))


def registry():
    fields = ['MainPID', 'InvocationID', 'ActiveState', 'SubState', 'NRestarts']
    result = subprocess.run(['/usr/bin/systemctl', 'show', UNIT, '--property=' + ','.join(fields)],
                            cwd='/', env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'}, timeout=3,
                            stdin=subprocess.DEVNULL, capture_output=True, check=True)
    require(not result.stderr and len(result.stdout) < 1024)
    rows = result.stdout.decode('ascii').splitlines()
    values = dict(row.split('=', 1) for row in rows)
    require(len(rows) == len(fields) and set(values) == set(fields) and values['ActiveState'] == 'active' and
            values['SubState'] == 'running' and values['NRestarts'] == '0' and
            re.fullmatch('[0-9a-f]{32}', values['InvocationID']) and int(values['InvocationID'], 16) != 0)
    pid = int(values['MainPID'])
    require(pid > 1)
    proc = Path('/proc') / str(pid)
    require((proc / 'cgroup').read_text().strip() == '0::/system.slice/' + UNIT)
    require((proc / 'ns/time').samefile('/proc/1/ns/time'))
    status = (proc / 'status').read_text().splitlines()
    for key, expected in [('Uid:', '999'), ('Gid:', '989')]:
        require(next(line for line in status if line.startswith(key)).split()[1:] == [expected] * 4)
    start = (proc / 'stat').read_text().rsplit(') ', 1)[1].split()[19]
    require(re.fullmatch('[1-9][0-9]*', start))
    held = (proc / 'fd/3').stat()
    require(stat.S_ISSOCK(held.st_mode))
    return {'unit': UNIT, 'pid': pid, 'invocationId': values['InvocationID'], 'startTicks': start,
            'sockfsDevice': str(held.st_dev), 'sockfsInode': str(held.st_ino)}


def inspect():
    require(sys.platform == 'linux' and os.getresuid() == (0, 0, 0) and os.getresgid() == (0, 0, 0))
    require(Path('/proc/self/ns/net').samefile('/proc/1/ns/net'))
    require(Path('/proc/self/ns/time').samefile('/proc/1/ns/time'))
    require(PARENT.resolve(strict=True) == PARENT)
    for ancestor in PARENT.parents:
        entry = ancestor.lstat()
        require(stat.S_ISDIR(entry.st_mode) and entry.st_uid == 0 and not entry.st_mode & 0o022)
    def facts(path):
        entry = path.lstat()
        return entry.st_dev, entry.st_ino, entry.st_uid, entry.st_gid, entry.st_mode
    parent, node = facts(PARENT), ENDPOINT.lstat()
    require(parent[2:] == (1001, 1001, stat.S_IFDIR | 0o700))
    require((node.st_uid, node.st_gid, node.st_mode, node.st_nlink) == (1001, 1001, stat.S_IFSOCK | 0o600, 1))
    before = registry()
    diagnostic(int(before['sockfsInode']), ENDPOINT, node)
    require(before == registry() and parent == facts(PARENT) and
            facts(ENDPOINT) == (node.st_dev, node.st_ino, node.st_uid, node.st_gid, node.st_mode))
    return {'schemaVersion': 1, 'registry': before, 'bootId': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'machineId': Path('/etc/machine-id').read_text().strip(), 'parentDevice': str(parent[0]),
            'parentInode': str(parent[1]), 'socketDevice': str(node.st_dev), 'socketInode': str(node.st_ino)}


if __name__ == '__main__':
    try:
        require(len(sys.argv) == 1)
        print(json.dumps(inspect(), sort_keys=True, separators=(',', ':')))
    except (OSError, ValueError, KeyError, IndexError, StopIteration, struct.error, subprocess.SubprocessError):
        sys.exit('Linux successor listener observation refused')
