"""Bind G1 to one registry and one observer, then hand its sealed state over.

Run as root in the qualification guest, isolated: ``python3 -I -S <file> ready``
before G1 and ``python3 -I -S <file> seal`` directly after it.

``ready`` records the two running units for prepare-linux-successor-g1.sh.
``seal`` requires exactly those processes again. It lets the management account
read the installed state, gives the observer its pinned inputs and copies what
the observer sealed to the controllers' fixed paths. An observer that was
replaced in between is refused: its process is not the one recorded here, and
not the one named in the sealed g1 record. Nothing is ever overwritten, so a
``seal`` that stopped after its first write refuses to run again:

* Without ``/run/gjc-successor/g1/pins.json`` the observer has read nothing.
  Remove ``session.json`` and the files in ``/run/gjc-successor/g1``, then retry.
* With it, the observer may already have sealed its only chain. Start no
  transaction; this guest cannot be used any more.

Before ``ready``, install the registry's own ``transition.key``, ``plan.json`` and
a copy of its ``scope.json`` in ``/etc/gjc-successor`` (root, 0400).
"""
import base64
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import time

REGISTRY = 'gjc-first-install-registry.service'
OBSERVER = 'gjc-successor-observer.service'
READY = '/run/gjc-successor/observer/ready.json'
LIVE_SCOPE = '/run/gjc-first-install/peer/scope.json'
INPUTS = '/etc/gjc-successor'
STATE = '/var/lib/gjc-successor/controller'
G1 = '/run/gjc-successor/g1'
SEALED = '/run/gjc-successor/sealed'
SETUP = '/etc/gjc-first-install/g003-first-install-v1'
WITNESS = f'{SETUP}/install-attempt/startup-witness.json'
NODE = '/opt/gjc-first-install/g003-first-install-v1/controller/runtime/bin/node'
COLLECTOR = '/opt/gjc-successor/management/scripts/collect-linux-successor-snapshot.mjs'
REGISTRY_READY = 'gjc-successor-registry-ready:'
OBSERVER_READY = 'gjc-successor-observer-ready:'
OBSERVER_SEALED = 'gjc-successor-observer-g1-sealed'
OBSERVER_UID = 1001
SEAL_SECONDS = 60
LARGE = 128 << 20
HEX32 = re.compile(r'^[0-9a-f]{32}$')
HEX64 = re.compile(r'^[0-9a-f]{64}$')
ENVIRONMENT = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'TZ': 'UTC'}


def require(condition):
    if not condition:
        raise ValueError('handoff')


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def run(argv, seconds=15):
    done = subprocess.run(argv, cwd='/', env=ENVIRONMENT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=seconds)
    require(done.returncode == 0 and not done.stderr)
    return done.stdout


def read(path, maximum, owner=(0, 0), modes=(0o400, 0o440, 0o444, 0o600, 0o640, 0o644)):
    """Read one unlinked-proof regular file whose identity does not move."""
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and (before.st_uid, before.st_gid) == owner and
                stat.S_IMODE(before.st_mode) in modes and 0 < before.st_size <= maximum)
        pieces = []
        while True:
            block = os.read(fd, 1 << 20)
            if not block:
                break
            pieces.append(block)
        raw = b''.join(pieces)
        for after in (os.fstat(fd), os.lstat(path)):
            require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                    (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns))
        require(len(raw) == before.st_size)
        return raw
    finally:
        os.close(fd)


def directory(path, group=0, mode=None):
    entry = os.lstat(path)
    require(stat.S_ISDIR(entry.st_mode) and (entry.st_uid, entry.st_gid) == (0, group) and not entry.st_mode & 0o7022 and
            (mode is None or stat.S_IMODE(entry.st_mode) == mode))


def create(parent, name, raw, group=0, mode=0o400):
    """Write under a temporary name, then rename it in place.

    Only root writes to these directories, so the check before the rename keeps
    an existing file. A hard link would do that without a check, but the file
    would have two names for a moment and the polling observer refuses that.
    """
    temporary, target = f'{parent}/.{name}.{os.getpid()}', f'{parent}/{name}'
    require(not os.path.lexists(target))
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(raw)
        while view:
            view = view[os.write(fd, view):]
        os.fchown(fd, 0, group)
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(temporary, target)
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def boot_id():
    with open('/proc/sys/kernel/random/boot_id', encoding='ascii') as stream:
        return stream.read().strip()


def unit(name):
    names = ('ActiveState', 'ControlGroup', 'InvocationID', 'MainPID', 'NRestarts', 'Restart', 'SubState')
    shown = run(['/usr/bin/systemctl', 'show', name, '--property=' + ','.join(names)]).decode('ascii')
    facts = dict(line.split('=', 1) for line in shown.splitlines())
    require(set(facts) == set(names) and facts['ActiveState'] == 'active' and facts['SubState'] == 'running' and
            facts['NRestarts'] == '0' and facts['Restart'] == 'no' and
            facts['ControlGroup'] == '/system.slice/' + name and HEX32.fullmatch(facts['InvocationID']))
    pid = int(facts['MainPID'])
    require(pid > 1)
    with open(f'/proc/{pid}/cgroup', encoding='ascii') as stream:
        require(stream.read().strip() == '0::' + facts['ControlGroup'])
    with open(f'/proc/{pid}/stat', encoding='latin-1') as stream:
        ticks = stream.read().rpartition(')')[2].split()[19]
    return {'unit': name, 'invocationId': facts['InvocationID'], 'pid': pid, 'startTicks': ticks}


def messages(item, boot):
    raw = run(['/usr/bin/journalctl', '--no-pager', '--quiet', '--output=json', '--boot=' + boot.replace('-', ''),
               '_SYSTEMD_UNIT=' + item['unit'], '_SYSTEMD_INVOCATION_ID=' + item['invocationId'], f"_PID={item['pid']}"])
    return [row for row in map(json.loads, raw.splitlines()) if isinstance(row.get('MESSAGE'), str)]


def plan_and_scope(boot, registry):
    """The root copies that controllers use must describe this very registry."""
    plan = json.loads(read(f'{INPUTS}/plan.json', 65536))
    with open('/etc/machine-id', encoding='ascii') as stream:
        machine = stream.read().strip()
    require(plan['bootId'] == boot and plan['machineId'] == machine and HEX64.fullmatch(plan['scopeFingerprint']))
    raw = read(f'{INPUTS}/scope.json', 65536)
    require(raw == read(LIVE_SCOPE, 65536, (999, 989), (0o600,)))
    # A controller with another key would open its transaction and then fail.
    key = read(f'{INPUTS}/transition.key', 32, modes=(0o400, 0o600))
    require(len(key) == 32 and key == read(f'{SETUP}/transition.key', 32, modes=(0o400, 0o600)))
    scope = json.loads(raw)
    peer = scope['peerIdentity']
    require(scope['scopeFingerprint'] == plan['scopeFingerprint'] and scope['scope']['bootId'] == boot and
            scope['scope']['machineId'] == machine and peer['pid'] == registry['pid'] and
            peer['startTime'] == registry['startTicks'])
    return plan


def ready():
    boot = boot_id()
    directory(os.path.dirname(READY))
    registry, observer = unit(REGISTRY), unit(OBSERVER)
    plan = plan_and_scope(boot, registry)
    announced = [row for row in messages(registry, boot) if row['MESSAGE'].startswith(REGISTRY_READY)]
    require(len(announced) == 1 and announced[0]['MESSAGE'] == REGISTRY_READY + plan['scopeFingerprint'])
    watching = [row for row in messages(observer, boot) if row['MESSAGE'].startswith(OBSERVER_READY)]
    require(len(watching) == 1)
    # Both units are still the ones whose announcements were read.
    require(unit(REGISTRY) == registry and unit(OBSERVER) == observer and boot_id() == boot)
    create(os.path.dirname(READY), os.path.basename(READY), canonical({
        'schemaVersion': 1, 'kind': 'gjc-successor-g1-readiness', 'bootId': boot,
        'registry': {**registry, 'scopeFingerprint': plan['scopeFingerprint'],
                     'initialJournalCursor': announced[0]['__CURSOR']}, 'observer': observer}))


def collect():
    """Read the installed state as the management account, without any privilege."""
    raw = run(['/usr/bin/setpriv', '--reuid=1000', '--regid=1000', '--clear-groups', '--no-new-privs',
               '--bounding-set=-all', '--inh-caps=-all', '--ambient-caps=-all', '--', NODE, COLLECTOR], 120)
    bundle = json.loads(raw)
    require(set(bundle) == {'schemaVersion', 'kind', 'collectorSha256', 'serviceControlWrites', 'snapshot', 'session'} and
            bundle['schemaVersion'] == 1 and bundle['kind'] == 'gjc-linux-successor-snapshot-collection' and
            bundle['serviceControlWrites'] == 0 and
            bundle['collectorSha256'] == sha256(read(COLLECTOR, 1 << 20)))
    values = {}
    for name in ('snapshot', 'session'):
        values[name] = base64.b64decode(bundle[name]['bytesBase64'], validate=True)
        require(sha256(values[name]) == bundle[name]['sha256'])
    return bundle['collectorSha256'], values['snapshot'], values['session']


def seal():
    boot = boot_id()
    recorded = json.loads(read(READY, 65536))
    observer = recorded['observer']

    def unchanged():
        registry = {name: recorded['registry'][name] for name in ('unit', 'invocationId', 'pid', 'startTicks')}
        require(recorded['bootId'] == boot == boot_id() and unit(REGISTRY) == registry and unit(OBSERVER) == observer)

    unchanged()
    directory(INPUTS, mode=0o700)
    directory(STATE, mode=0o700)
    directory(G1, OBSERVER_UID, 0o750)
    require(not os.listdir(STATE) and not os.listdir(G1) and
            not any(os.path.lexists(f'{INPUTS}/{name}') for name in ('session.json', 'g1.json')))
    witness = read(WITNESS, 1 << 20)
    collector_sha256, snapshot, session = collect()
    unchanged()

    # The observer reads all three as soon as the pins appear, so they come last.
    create(INPUTS, 'session.json', session)
    create(G1, 'snapshot.json', snapshot, OBSERVER_UID, 0o440)
    create(G1, 'startup-witness.json', witness, OBSERVER_UID, 0o440)
    create(G1, 'pins.json', canonical({'schemaVersion': 1, 'collectorSha256': collector_sha256,
                                       'snapshotSha256': sha256(snapshot), 'startupWitnessSha256': sha256(witness)}),
           OBSERVER_UID, 0o440)
    deadline = time.monotonic() + SEAL_SECONDS
    while not any(row['MESSAGE'] == OBSERVER_SEALED for row in messages(observer, boot)):
        require(time.monotonic() < deadline)
        unchanged()
        time.sleep(0.5)

    owner = (OBSERVER_UID, OBSERVER_UID)
    document, retained, marker = (read(f'{SEALED}/{name}.json', LARGE, owner, (0o400,))
                                  for name in ('document', 'retained', 'g1'))
    g1 = json.loads(marker)
    anchor = json.loads(document)['anchor']
    require(g1['kind'] == 'g1' and g1['bootId'] == boot and
            g1['sampler'] == {'pid': observer['pid'], 'startTicks': observer['startTicks']} and
            g1['anchorFingerprint'] == sha256(canonical(anchor)) == json.loads(retained)['anchorFingerprint'] and
            canonical(anchor['snapshot']) == snapshot)
    unchanged()
    create(STATE, 'journal.json', canonical({name: base64.b64encode(raw).decode('ascii')
                                            for name, raw in (('document', document), ('retained', retained))}), mode=0o600)
    create(INPUTS, 'g1.json', marker)
    print(json.dumps({'anchorFingerprint': g1['anchorFingerprint'], 'g1Sha256': sha256(marker),
                      'collectorSha256': collector_sha256}, sort_keys=True))


def main():
    require(sys.platform == 'linux' and sys.flags.isolated == 1 and sys.flags.no_site == 1 and
            os.getresuid() == (0, 0, 0) and os.getresgid() == (0, 0, 0) and
            len(sys.argv) == 2 and sys.argv[1] in ('ready', 'seal'))
    os.umask(0o077)
    {'ready': ready, 'seal': seal}[sys.argv[1]]()


if __name__ == '__main__':
    try:
        main()
    except (AssertionError, KeyError, IndexError, OSError, TypeError, ValueError, subprocess.SubprocessError):
        sys.exit('LINUX_SUCCESSOR_G1_HANDOFF_REFUSED')
