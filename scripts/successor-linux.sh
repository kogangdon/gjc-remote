#!/bin/bash -p
# Launch one successor transaction from its own prepared management copy. The
# administrator first verifies this installed file, then runs it as the main
# process of a transient unit in the qualification guest:
#
#   systemd-run --wait --pipe --service-type=exec --slice=system.slice \
#     --property=Restart=no --unit=gjc-successor-controller-GENERATION-OPERATION.service \
#     -- /bin/bash --noprofile --norc -p \
#     /opt/gjc-successor/controllers/GENERATION-OPERATION/scripts/successor-linux.sh \
#     OPERATION COPY_SHA256 DELEGATION_SHA256 < request.json
#
# Do not pass --collect: a controller that stops at R1 or R2 stays visible as a
# failed unit. It ends with status 1, the only status that the observer accepts
# as a retired predecessor. Refusals of this launcher end with 2 instead; run
# `systemctl reset-failed UNIT` before the same unit name is used again. Status 1
# is a planned stop only if the receipt says ambiguous=false. After ambiguous=true
# start no further controller: the kept journal may be older than CONTROL.
#
# request.json is a regular file with exactly the canonical JSON of the request in
# the delegation, without a final newline.
# COPY_SHA256 is the preparedCopySha256 that prepare-linux-successor-management.mjs
# reported. Required before the start, all owned by root:
#   /etc/gjc-successor            plan.json, scope.json, transition.key (before G1),
#                                 session.json, g1.json (from the G1 handoff)
#   /etc/gjc-successor/delegations/DELEGATION_SHA256.json (0400), the path that the
#                                 copy was prepared with; a recovery also needs the
#                                 delegation of the update that it continues
#   /var/lib/gjc-successor/controller/journal.json, for a recovery checkpoint.json
#   /opt/gjc-successor/controllers (0700)
# The observer opens a transaction once, as soon as it sees the credential. All of
# this is therefore checked first.
if [[ ${BASH_SOURCE[0]} != "$0" || ${#BASH_SOURCE[@]} != 1 ]] || (return 0 2>/dev/null); then
    return 64 || exit 64
fi
set -euo pipefail
umask 077
export LC_ALL=C PATH=/usr/bin:/bin
readonly hash='^[0-9a-f]{64}$'
if (( $# != 3 )) || [[ ! $1 =~ ^(update|rollback|uninstall|recover)$ || ! $2 =~ $hash || ! $3 =~ $hash ]]; then
    printf '%s\n' 'Usage: successor-linux.sh update|rollback|uninstall|recover COPY_SHA256 DELEGATION_SHA256 < request.json' >&2
    exit 64
fi
readonly operation=$1 copy=$2 delegation=$3
refuse() {
    printf '%s\n' 'Refusing successor transaction: its prepared copy, unit, plan and observer are required.' >&2
    exit 2
}
protected_directory() {
    local dir=$1 parent=${1%/*} mode
    if [[ $dir != / ]]; then
        protected_directory "${parent:-/}"
    fi
    [[ ! -L $dir && -d $dir && -O $dir && -G $dir ]] || refuse
    mode=$(/usr/bin/stat -c %a -- "$dir") || refuse
    (( (8#$mode & 07022) == 0 )) || refuse
}

[[ $- == *p* && $UID == 0 && $EUID == 0 && ${INVOCATION_ID:-} =~ ^[0-9a-f]{32}$ ]] || refuse
cgroup=$(</proc/self/cgroup) || refuse
[[ $cgroup =~ ^0::/system\.slice/gjc-successor-controller-([2-4])-$operation\.service$ ]] || refuse
readonly generation=${BASH_REMATCH[1]}
readonly root=/opt/gjc-successor/controllers/$generation-$operation
readonly entry=$root/native-control/src/service-entrypoint.js
readonly node=/opt/gjc-first-install/g003-first-install-v1/controller/runtime/bin/node
[[ $0 == "$root/scripts/successor-linux.sh" && -f $entry && ! -L $entry && -x $node && ! -L $node ]] || refuse

# The same digest that prepare-linux-successor-management.mjs reported. stdin is
# the request and must reach the command unread.
verify_copy() {
    local unsafe digest
    protected_directory "$root"
    cd "$root" || refuse
    unsafe=$(/usr/bin/find . -mindepth 1 \( ! -uid 0 -o ! -gid 0 -o \( ! -type d ! -links 1 \) -o \
        \( ! -type l \( -perm /7022 -o \( ! -type d ! -type f \) \) \) \) -printf x -quit) || refuse
    [[ -z $unsafe ]] || refuse
    digest=$(/usr/bin/find . -mindepth 1 -print0 | /usr/bin/sort -z |
        /usr/bin/tar --format=gnu --mtime=@0 --owner=0 --group=0 --numeric-owner --no-recursion --null --files-from=- -cf - |
        /usr/bin/sha256sum) || refuse
    [[ ${digest%% *} == "$copy" ]] || refuse
    cd / || refuse
}
verify_copy </dev/null

# Name this controller to the observer, once, and wait for the connection that
# the observer opens for it. A recovery waits until its predecessor has retired.
/usr/bin/python3 -I -S - "$generation" "$operation" "$delegation" "$INVOCATION_ID" "$root" 3<&0 <<'PY' || refuse
import base64, fcntl, hashlib, json, os, signal, stat, subprocess, sys, time

OBSERVER = 'gjc-successor-observer.service'
SOCKET = '/run/gjc-successor/control/observer.sock'
DIRECTORY = '/run/gjc-successor/observer-ipc'
CREDENTIAL = DIRECTORY + '/credential.json'
INPUTS = '/etc/gjc-successor'
STATE = '/var/lib/gjc-successor/controller'
LARGE = 48 << 20
WAIT_SECONDS = 120
generation, operation, delegation_sha256, invocation, root = sys.argv[1:]


def require(condition):
    if not condition:
        raise SystemExit(1)


def read(path, maximum, modes=None):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        facts = os.fstat(fd)
        require(stat.S_ISREG(facts.st_mode) and facts.st_uid == 0 and facts.st_nlink == 1 and
                facts.st_mode & 0o7022 == 0 and 0 < facts.st_size <= maximum and
                (modes is None or stat.S_IMODE(facts.st_mode) in modes))
        raw = os.read(fd, maximum + 1)
        require(len(raw) == facts.st_size)
        return raw
    finally:
        os.close(fd)


def observer():
    names = ['ActiveState', 'ControlGroup', 'InvocationID']
    shown = subprocess.run(['/usr/bin/systemctl', 'show', OBSERVER, '--property=' + ','.join(names)], check=True,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=10).stdout.decode('ascii')
    facts = dict(line.split('=', 1) for line in shown.splitlines())
    require(sorted(facts) == names and facts['ActiveState'] == 'active' and
            facts['ControlGroup'] == '/system.slice/' + OBSERVER and len(facts['InvocationID']) == 32)
    return {'unit': OBSERVER, 'invocationId': facts['InvocationID'], 'cgroup': facts['ControlGroup']}


def present(path):
    facts = os.lstat(path)
    require(stat.S_ISREG(facts.st_mode) and facts.st_uid == 0 and facts.st_nlink == 1 and
            facts.st_mode & 0o7022 == 0 and facts.st_size > 0)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()


def delegation(digest):
    raw = read(f'{INPUTS}/delegations/{digest}.json', 262144, (0o400, 0o600))
    require(hashlib.sha256(raw).hexdigest() == digest)
    return json.loads(raw)


plan_bytes = read(f'{INPUTS}/plan.json', 65536)
plan = json.loads(plan_bytes)
grant = delegation(delegation_sha256)
with open('/proc/sys/kernel/random/boot_id', encoding='ascii') as stream:
    boot = stream.read().strip()
with open('/etc/machine-id', encoding='ascii') as stream:
    machine = stream.read().strip()
matches = [item for item in plan['transactions'] if item['serviceGeneration'] == int(generation)]
require(len(matches) == 1)
transaction = matches[0]
require(transaction['operation'] == ('update' if operation == 'recover' else operation) and
        grant['operation'] == operation and plan['bootId'] == grant['bootId'] == boot and
        plan['machineId'] == grant['machineId'] == machine and
        all(grant[key] == transaction[key] for key in ('transactionId', 'transactionNonce')))
# The copy must have been prepared with this same delegation, at this path.
slot = read(f'{root}/native-control/src/service-linux-successor-installation.js', 1 << 20).decode()
require(f'"delegationPath":"{INPUTS}/delegations/{delegation_sha256}.json","delegationSha256":"{delegation_sha256}"' in slot)
# Everything else that the command reads before its first request to the observer.
read(f'{INPUTS}/session.json', LARGE)
require(len(read(f'{INPUTS}/transition.key', 32)) == 32)
scope = json.loads(read(f'{INPUTS}/scope.json', 65536))
g1 = json.loads(read(f'{INPUTS}/g1.json', LARGE))
kept = json.loads(read(f"{STATE}/{'checkpoint' if operation == 'recover' else 'journal'}.json", LARGE))
document, retained = (json.loads(base64.b64decode(kept[name], validate=True)) for name in ('document', 'retained'))
require(scope['scope']['bootId'] == g1['bootId'] == boot and
        grant['anchorFingerprint'] == g1['anchorFingerprint'] == retained['anchorFingerprint'])
present(f'{root}/native-control/build/Release/native_successor_controller.node')
# The request itself, read without moving the offset that the command starts from.
request = grant['request']
require(stat.S_ISREG(os.fstat(3).st_mode) and os.lseek(3, 0, os.SEEK_CUR) == 0 and
        os.pread(3, 262145, 0) == canonical(request))
# The command compares the stated state with CONTROL again, but only after the
# observer has opened the transaction.
entries, snapshot = document['entries'], document['anchor']['snapshot']
if operation == 'recover':
    delegation(entries[-1]['plan']['authorityFingerprint'])
    stated = {'transactionId': entries[-1]['transactionId'], 'journalFingerprint': entries[-1]['transactionFingerprint']}
else:
    final = entries[-1]['plan']['final'] if entries else snapshot['journalEntries'][-1]['value']['final']
    stated = {'serviceGeneration': final['serviceGeneration'], 'resourceProof': final['resourceProof'],
              'currentManifestFingerprint': final['manifestFingerprint']}
    if operation == 'rollback':
        stated['predecessorManifestFingerprint'] = \
            snapshot['records']['references']['value']['current']['artifacts'][0]['manifestFingerprint']
if 'applicationSequenceFloor' in request['expected']:
    stated['applicationSequenceFloor'] = entries[-1]['floor'] if entries else \
        snapshot['records']['applicationFloor']['value']['committedSequence']
require(request['expected'] == stated and request['roles'] == document['anchor']['installation']['roles'])
if operation == 'update':
    for name in ('applicationManifestPath', 'applicationSignaturePath', 'applicationArchivePath'):
        present(request['source'][name])
unit = f'gjc-successor-controller-{generation}-{operation}.service'
credential = json.dumps({
    'schemaVersion': 1, 'planBindingSha256': hashlib.sha256(plan_bytes).hexdigest(), 'bootId': boot,
    'transaction': transaction, 'stopPoint': grant['stopPoint'], 'observer': observer(),
    'controller': {'unit': unit, 'invocationId': invocation, 'cgroup': '/system.slice/' + unit},
}, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()

# One launcher at a time; the lock ends with this process.
lock = os.open(DIRECTORY, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
# A socket that still exists belongs to another controller's connection.
require(not os.path.lexists(SOCKET))
temporary = f'{DIRECTORY}/.{invocation}'
fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
try:
    require(os.write(fd, credential) == len(credential))
    os.fchown(fd, 0, 1001)
    os.fchmod(fd, 0o640)
    os.fsync(fd)
finally:
    os.close(fd)


def named():
    try:
        return read(CREDENTIAL, 16384) == credential
    except FileNotFoundError:
        return False


def connected():
    deadline = time.monotonic() + WAIT_SECONDS
    while time.monotonic() < deadline:
        try:
            facts = os.lstat(SOCKET)
        except FileNotFoundError:
            time.sleep(0.1)
            continue
        # The socket is this controller's only while the credential still names it.
        return (stat.S_ISSOCK(facts.st_mode) and facts.st_uid == 1001 and
                stat.S_IMODE(facts.st_mode) == 0o600 and named())
    return False


# Unless it was taken up, the credential must not outlive this process: the
# observer would open the transaction or the one recovery for a controller that
# has ended. Only SIGKILL can still leave it behind.
def stopped(*_):
    # systemd may send a second SIGTERM; it must not interrupt the removal.
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    sys.exit(1)


signal.signal(signal.SIGTERM, stopped)
taken = False
try:
    os.rename(temporary, CREDENTIAL)
    taken = connected()
finally:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    if not taken and named():
        os.unlink(CREDENTIAL)
raise SystemExit(0 if taken else 1)
PY

# Keep this PID, stdin and the exit status. The copy compares this environment exactly.
exec /usr/bin/env -i PATH=/usr/bin:/bin HOME=/nonexistent LANG=C LC_ALL=C TZ=UTC INVOCATION_ID="$INVOCATION_ID" \
    "$node" "$entry" "$operation"
