"""Read one fixed target as the nonprivileged G004 management account.

The caller must independently pin this observer and the command it executes.
No target, PID, path or environment is accepted as a selector. The result is
one observation, not authorization or proof of an install/status outcome.
"""
import json
import os
import pwd
import re
import subprocess
import sys
import time


def observe():
    uid = os.getuid()
    gid = os.getgid()
    if (sys.platform != 'linux' or os.uname().machine != 'x86_64' or uid == 0 or
            os.getresuid() != (uid, uid, uid) or os.getresgid() != (gid, gid, gid) or
            pwd.getpwuid(uid).pw_name != 'gjc-status-test' or any(group != gid for group in os.getgroups())):
        raise ValueError('collector identity')
    with open('/proc/self/status', encoding='ascii') as source:
        status = dict(line.rstrip().split(':', 1) for line in source.read(32768).splitlines() if ':' in line)
    if any(int(status['Cap' + cap], 16) != 0 for cap in ('Inh', 'Prm', 'Eff', 'Amb')):
        raise ValueError('collector capabilities')
    def boot_id():
        with open('/proc/sys/kernel/random/boot_id', encoding='ascii') as source:
            value = source.read(64).strip()
        if not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', value):
            raise ValueError('boot identity')
        return value
    boot = boot_id()
    fields = ('Id', 'LoadState', 'ActiveState', 'SubState', 'InvocationID', 'ActiveEnterTimestampMonotonic')
    start = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    out = subprocess.run(['/usr/bin/systemctl', 'show', 'multi-user.target', '--property=' + ','.join(fields)],
                         cwd='/', env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'LANG': 'C', 'TZ': 'UTC'},
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3, check=True)
    end = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    if out.stderr or not 0 < len(out.stdout) <= 1024 or boot != boot_id():
        raise ValueError('incomplete observation')
    rows = out.stdout.decode('ascii').splitlines()
    values = dict(row.split('=', 1) for row in rows)
    if (len(rows) != len(fields) or set(values) != set(fields) or values['Id'] != 'multi-user.target' or
            values['LoadState'] != 'loaded' or values['ActiveState'] != 'active' or values['SubState'] != 'active' or
            not re.fullmatch(r'[a-f0-9]{32}', values['InvocationID']) or int(values['InvocationID'], 16) == 0 or
            not re.fullmatch(r'[1-9][0-9]{0,19}', values['ActiveEnterTimestampMonotonic']) or
            int(values['ActiveEnterTimestampMonotonic']) * 1000 > start):
        raise ValueError('target epoch unavailable')
    return {'schemaVersion': 1, 'kind': 'gjc-first-install-target-epoch', 'target': 'multi-user.target', 'bootId': boot,
            'uid': uid, 'startedAtBootNs': str(start), 'endedAtBootNs': str(end), 'invocationId': values['InvocationID'],
            'activeEnterMonotonicUsec': values['ActiveEnterTimestampMonotonic'], 'loadState': 'loaded',
            'activeState': 'active', 'subState': 'active'}


if __name__ == '__main__':
    try:
        if len(sys.argv) != 1:
            raise ValueError('unexpected arguments')
        print(json.dumps(observe(), sort_keys=True, separators=(',', ':')))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        sys.exit(1)
