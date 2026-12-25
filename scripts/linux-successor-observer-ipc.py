"""One-connection, credential-bound Linux IPC bridge for the successor observer.

Run only as ``python3 -I -S <this-file> server`` (observer UID 1001) or
``python3 -I -S <this-file> client`` (controller UID 0). The fixed credential
file is supplied by the administrator; neither role accepts a path or command.
The observer-side Node process is the server's parent and exchanges frames over
its dedicated stdin/stdout pipes. The controller-side Node process is the
client's parent and uses the same pipe framing contract.
"""

import base64
import hashlib
import json
import os
import re
import selectors
import signal
import socket
import stat
import struct
import sys
import time


CODE = 'LINUX_SUCCESSOR_OBSERVER_IPC_REFUSED'
OBSERVER_UID = 1001
ROOT_UID = 0
SOCKET_PATH = '/run/gjc-successor/control/observer.sock'
SUCCESSOR_DIRECTORY = 'gjc-successor'
CREDENTIAL_DIRECTORY = 'observer-ipc'
CREDENTIAL_FILE = 'credential.json'
CREDENTIAL_PATH = f'/run/{SUCCESSOR_DIRECTORY}/{CREDENTIAL_DIRECTORY}/{CREDENTIAL_FILE}'
MAX_FRAME_BYTES = 65536
MAX_CHAIN_BYTES = 256 * 1024 * 1024
MAX_SAMPLE_FENCE_BYTES = 20 * 1024 * 1024
CHAIN_CHUNK_BYTES = 45 * 1024
FRAME_TIMEOUT_SECONDS = 15.0
# A controller connects with its first request. An update inspects the whole new
# release before that, which took up to 13 s in the qualification guests.
ACCEPT_TIMEOUT_SECONDS = 120.0
MAX_SEQUENCE = 1_000_000
OPERATIONS = frozenset(('recordStop', 'retire', 'sampleFence', 'readChain', 'commitHandover',
                        'stepFence', 'checkpoint', 'publicationRevalidation'))
STREAM_OPERATIONS = frozenset(('sampleFence', 'readChain'))
HEX32 = re.compile(r'^[0-9a-f]{32}$')
HEX64 = re.compile(r'^[0-9a-f]{64}$')
BOOT_ID = re.compile(r'^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$')
UNIT = re.compile(r'^[A-Za-z0-9_.@:-]{1,128}\.(?:service|scope)$')
CONTROLLER_UNIT = re.compile(r'^gjc-successor-controller-[a-z0-9-]{1,80}\.service$')
ACTION = re.compile(r'^[a-z][a-z-]{0,63}$')
TX_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')
UINT = re.compile(r'^(?:0|[1-9][0-9]{0,19})$')
MAX_U64 = (1 << 64) - 1


class Refused(Exception):
    pass


def require(condition):
    if not condition:
        raise Refused()


def exact(value, keys):
    require(type(value) is dict and set(value) == set(keys))
    return value


def canonical_bytes(value):
    validate_json(value)
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


def validate_json(value, depth=0, budget=None):
    if budget is None:
        budget = [0]
    budget[0] += 1
    require(depth <= 48 and budget[0] <= 500_000)
    if value is None or type(value) is bool:
        return
    if type(value) is int:
        require(-(1 << 53) < value < (1 << 53))
        return
    if type(value) is str:
        require(not any(0xD800 <= ord(char) <= 0xDFFF for char in value))
        return
    if type(value) is list:
        for item in value:
            validate_json(item, depth + 1, budget)
        return
    require(type(value) is dict)
    for key, item in value.items():
        require(type(key) is str and not any(0xD800 <= ord(char) <= 0xDFFF for char in key))
        validate_json(item, depth + 1, budget)


def reject_constant(_value):
    raise Refused()


def reject_duplicate_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def parse_canonical(raw, maximum=MAX_FRAME_BYTES):
    require(type(raw) is bytes and 0 < len(raw) <= maximum)
    try:
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=reject_duplicate_pairs,
                           parse_constant=reject_constant)
        require(canonical_bytes(value) == raw)
        return value
    except (UnicodeDecodeError, ValueError, TypeError, OverflowError, RecursionError):
        raise Refused() from None


def decimal(value, positive=False):
    require(type(value) is str and UINT.fullmatch(value) is not None)
    number = int(value)
    require(number <= MAX_U64 and (not positive or number > 0))
    return number


def safe_integer(value, minimum, maximum):
    require(type(value) is int and minimum <= value <= maximum)
    return value


def read_file(path, maximum):
    with open(path, 'rb', buffering=0) as stream:
        raw = stream.read(maximum + 1)
    require(len(raw) <= maximum)
    return raw


def open_directory(parent_fd, name, uid, gid=None, mode=None):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    fd = os.open(name, flags, dir_fd=parent_fd)
    try:
        details = os.fstat(fd)
        require(stat.S_ISDIR(details.st_mode) and details.st_uid == uid and
                (gid is None or details.st_gid == gid) and
                (mode is None or stat.S_IMODE(details.st_mode) == mode))
        return fd
    except Exception:
        os.close(fd)
        raise


def secure_directories():
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    run_fd = os.open('/run', flags)
    run = os.fstat(run_fd)
    require(stat.S_ISDIR(run.st_mode) and run.st_uid == ROOT_UID and (stat.S_IMODE(run.st_mode) & 0o022) == 0)
    root_fd = None
    try:
        root_fd = open_directory(run_fd, SUCCESSOR_DIRECTORY, ROOT_UID)
        root = os.fstat(root_fd)
        require((stat.S_IMODE(root.st_mode) & 0o022) == 0)
    except Exception:
        if root_fd is not None:
            os.close(root_fd)
        raise
    finally:
        os.close(run_fd)
    credential_dir_fd = None
    try:
        credential_dir_fd = open_directory(root_fd, CREDENTIAL_DIRECTORY, ROOT_UID, OBSERVER_UID, 0o750)
        socket_dir_fd = open_directory(root_fd, 'control', OBSERVER_UID, mode=0o700)
    except Exception:
        if credential_dir_fd is not None:
            os.close(credential_dir_fd)
        raise
    finally:
        os.close(root_fd)
    return credential_dir_fd, socket_dir_fd


def load_credential(credential_dir_fd):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    fd = os.open(CREDENTIAL_FILE, flags, dir_fd=credential_dir_fd)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == ROOT_UID and before.st_gid == OBSERVER_UID and
                stat.S_IMODE(before.st_mode) == 0o640 and before.st_nlink == 1 and 0 < before.st_size <= 16384)
        pieces = []
        remaining = 16385
        while remaining:
            block = os.read(fd, min(4096, remaining))
            if not block:
                break
            pieces.append(block)
            remaining -= len(block)
        after = os.fstat(fd)
        require(sum(map(len, pieces)) == before.st_size and (before.st_dev, before.st_ino, before.st_size,
                before.st_mtime_ns, before.st_ctime_ns) ==
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns))
        raw = b''.join(pieces)
    finally:
        os.close(fd)
    config = parse_canonical(raw, 16384)
    validate_credential(config)
    return config


def actor(value):
    exact(value, ('unit', 'invocationId', 'cgroup'))
    require(type(value['unit']) is str and UNIT.fullmatch(value['unit']) is not None and
            type(value['invocationId']) is str and HEX32.fullmatch(value['invocationId']) is not None and
            value['cgroup'] == '/system.slice/' + value['unit'])
    return value


def transaction(value):
    exact(value, ('serviceGeneration', 'operation', 'transactionId', 'transactionNonce'))
    safe_integer(value['serviceGeneration'], 2, (1 << 31) - 1)
    require(type(value['operation']) is str and value['operation'] in ('update', 'rollback', 'uninstall') and
            type(value['transactionId']) is str and TX_ID.fullmatch(value['transactionId']) is not None and
            type(value['transactionNonce']) is str and HEX32.fullmatch(value['transactionNonce']) is not None)
    return value


def validate_credential(value):
    exact(value, ('schemaVersion', 'planBindingSha256', 'bootId', 'transaction', 'controller', 'observer', 'stopPoint'))
    require(type(value['schemaVersion']) is int and value['schemaVersion'] == 1 and
            type(value['planBindingSha256']) is str and
            HEX64.fullmatch(value['planBindingSha256']) is not None and type(value['bootId']) is str and
            BOOT_ID.fullmatch(value['bootId']) is not None)
    transaction(value['transaction'])
    # The administrator's delegation names the stop point; a request cannot.
    require(value['stopPoint'] == 'none' or
            (value['stopPoint'] in ('R1', 'R2') and value['transaction']['operation'] == 'update'))
    actor(value['controller'])
    actor(value['observer'])
    require(value['controller']['unit'] != value['observer']['unit'] and value['controller'] != value['observer'])


def boot_id():
    value = read_file('/proc/sys/kernel/random/boot_id', 64).decode('ascii').strip()
    require(BOOT_ID.fullmatch(value) is not None)
    return value


def proc_stat(pid):
    raw = read_file('/proc/' + str(pid) + '/stat', 8192).decode('ascii')
    close = raw.rfind(')')
    require(close > 0)
    fields = raw[close + 2:].split()
    require(len(fields) >= 20)
    return safe_integer(int(fields[1]), 1, (1 << 31) - 1), decimal(fields[19], True)


def proc_uid(pid):
    raw = read_file('/proc/' + str(pid) + '/status', 16384).decode('ascii')
    values = [line.split() for line in raw.splitlines() if line.startswith('Uid:')]
    require(len(values) == 1 and len(values[0]) == 5)
    return safe_integer(int(values[0][2]), 0, (1 << 32) - 1)


def proc_cgroup(pid):
    raw = read_file('/proc/' + str(pid) + '/cgroup', 16384).decode('ascii')
    records = [line.split(':', 2) for line in raw.splitlines()]
    unified = [record[2] for record in records if len(record) == 3 and record[0] == '0' and record[1] == '']
    require(len(unified) == 1)
    return unified[0]


def proc_invocation(pid):
    raw = read_file('/proc/' + str(pid) + '/environ', 1 << 20)
    found = [item.split(b'=', 1)[1].decode('ascii') for item in raw.split(b'\0')
             if item.startswith(b'INVOCATION_ID=')]
    require(len(found) == 1 and HEX32.fullmatch(found[0]) is not None)
    return found[0]


def proc_identity(pid, include_invocation=True):
    parent, start_ticks = proc_stat(pid)
    uid = proc_uid(pid)
    cgroup = proc_cgroup(pid)
    invocation = proc_invocation(pid) if include_invocation else None
    parent_again, start_again = proc_stat(pid)
    require(parent == parent_again and start_ticks == start_again)
    return {'pid': pid, 'parentPid': parent, 'startTicks': start_ticks, 'uid': uid,
            'cgroup': cgroup, 'invocationId': invocation}


def validate_actor_process(actor_value, uid, pid, include_invocation=True):
    details = proc_identity(pid, include_invocation)
    require(details['uid'] == uid and details['cgroup'] == actor_value['cgroup'] and
            (not include_invocation or details['invocationId'] == actor_value['invocationId']))
    return details


def validate_helper_process(pid, start_ticks, uid, expected_actor, parent_pid):
    details = proc_identity(pid)
    require(details['uid'] == uid and details['startTicks'] == start_ticks and
            details['parentPid'] == parent_pid and details['cgroup'] == expected_actor['cgroup'] and
            details['invocationId'] == expected_actor['invocationId'])
    parent = validate_actor_process(expected_actor, uid, parent_pid)
    return details, parent


def validate_runtime(config, role):
    require(sys.platform == 'linux' and sys.flags.isolated == 1 and sys.flags.no_site == 1)
    require(boot_id() == config['bootId'])
    if role == 'server':
        require(os.geteuid() == OBSERVER_UID)
        expected = config['observer']
        uid = OBSERVER_UID
    else:
        require(os.geteuid() == ROOT_UID)
        expected = config['controller']
        uid = ROOT_UID
    details = proc_identity(os.getpid())
    require(details['uid'] == uid and details['cgroup'] == expected['cgroup'] and
            details['invocationId'] == expected['invocationId'])
    parent = validate_actor_process(expected, uid, details['parentPid'])
    # Tick counts cross the wire as decimal strings, never as JSON integers.
    parent_start = str(parent['startTicks'])
    return details, {'unit': expected['unit'], 'invocationId': expected['invocationId'],
                     'pid': details['parentPid'], 'startTicks': parent_start, 'cgroup': parent['cgroup']}


def peer_credentials(connection):
    require(hasattr(socket, 'SO_PEERCRED'))
    raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
    require(len(raw) == struct.calcsize('3i'))
    pid, uid, _gid = struct.unpack('3i', raw)
    require(pid > 0)
    return pid, uid


class FrameReader:
    def __init__(self, fd, connection=None):
        self.fd = fd
        self.connection = connection
        self.buffer = bytearray()

    def read(self, idle=False):
        # The next request can be minutes away. Only a frame that has begun, or
        # an expected response, is bounded. A closed peer still ends the wait.
        deadline = None if idle else time.monotonic() + FRAME_TIMEOUT_SECONDS
        with selectors.DefaultSelector() as selector:
            selector.register(self.fd, selectors.EVENT_READ)
            while True:
                newline = self.buffer.find(b'\n')
                if newline >= 0:
                    require(newline <= MAX_FRAME_BYTES)
                    raw = bytes(self.buffer[:newline])
                    del self.buffer[:newline + 1]
                    return parse_canonical(raw)
                require(len(self.buffer) <= MAX_FRAME_BYTES)
                if deadline is None and self.buffer:
                    deadline = time.monotonic() + FRAME_TIMEOUT_SECONDS
                remaining = None if deadline is None else deadline - time.monotonic()
                require((remaining is None or remaining > 0) and selector.select(remaining))
                if self.connection is None:
                    block = os.read(self.fd, 4096)
                else:
                    block = self.connection.recv(4096)
                if not block:
                    require(not self.buffer)
                    return None
                self.buffer.extend(block)


def write_all(fd, raw, connection=None):
    deadline = time.monotonic() + FRAME_TIMEOUT_SECONDS
    offset = 0
    with selectors.DefaultSelector() as selector:
        selector.register(fd, selectors.EVENT_WRITE)
        while offset < len(raw):
            remaining = deadline - time.monotonic()
            require(remaining > 0 and selector.select(remaining))
            if connection is None:
                wrote = os.write(fd, raw[offset:])
            else:
                wrote = connection.send(raw[offset:])
            require(wrote > 0)
            offset += wrote


def write_frame(fd, value, connection=None):
    raw = canonical_bytes(value)
    require(len(raw) <= MAX_FRAME_BYTES)
    write_all(fd, raw + b'\n', connection)


def valid_hash(value):
    return type(value) is str and HEX64.fullmatch(value) is not None


def validate_body(operation, body, config):
    require(type(body) is dict)
    expected_tx = config['transaction']
    if operation == 'sampleFence' or operation == 'readChain':
        exact(body, ())
        return
    if operation == 'retire':
        # The observer cannot open CONTROL. The controller sends the published
        # head and the four entries it must match against the step fences.
        exact(body, ('stopCommitment', 'journal'))
        journal = exact(body['journal'], ('head', 'tail', 'pending'))
        require(valid_hash(body['stopCommitment']) and journal['pending'] is None and
                type(journal['head']) is dict and type(journal['tail']) is list and len(journal['tail']) == 4 and
                all(type(entry) is dict for entry in journal['tail']))
        return
    if operation == 'stepFence':
        exact(body, ('nextEntryPosition', 'previousJournalFingerprint'))
        position = exact(body['nextEntryPosition'], ('sequence', 'serviceGeneration', 'transactionId',
                                                     'transactionNonce', 'ordinal', 'action', 'substep'))
        safe_integer(position['sequence'], 1, (1 << 31) - 1)
        safe_integer(position['ordinal'], 0, (1 << 31) - 1)
        require(valid_hash(body['previousJournalFingerprint']) and type(position['serviceGeneration']) is int and
                all(position[key] == expected_tx[key]
                    for key in ('serviceGeneration', 'transactionId', 'transactionNonce')) and
                type(position['action']) is str and ACTION.fullmatch(position['action']) is not None and
                position['substep'] in ('none', 'intent', 'action', 'observed'))
        return
    if operation == 'checkpoint':
        exact(body, ('point', 'headFingerprint'))
        require(body['point'] in ('R1', 'R2') and body['point'] == config['stopPoint'] and
                valid_hash(body['headFingerprint']))
        return
    if operation == 'publicationRevalidation':
        exact(body, ('reservationFingerprint', 'current', 'candidate'))
        require(expected_tx['operation'] == 'update' and valid_hash(body['reservationFingerprint']))
        for name in ('current', 'candidate'):
            artifact = exact(body[name], ('manifestFingerprint', 'releaseTreeFingerprint', 'bindingFingerprint'))
            require(all(valid_hash(value) for value in artifact.values()))
        return
    if operation == 'recordStop':
        exact(body, ('request', 'response', 'observerMac'))
        require(valid_hash(body['observerMac']))
        request = exact(body['request'], ('schemaVersion', 'operation', 'scope', 'trial', 'transaction', 'socket',
                                          'ordinal', 'challenge'))
        require(type(request['schemaVersion']) is int and request['schemaVersion'] == 1 and
                request['operation'] == 'stop-expect' and
                type(request['challenge']) is str and HEX64.fullmatch(request['challenge']) is not None)
        scope = exact(request['scope'], ('guest', 'machineId', 'bootId', 'serviceKey', 'registryInvocation'))
        require(scope['guest'] == 'gjc-issue240-successor' and type(scope['machineId']) is str and
                HEX32.fullmatch(scope['machineId']) is not None and scope['bootId'] == config['bootId'] and
                type(scope['serviceKey']) is str and 1 <= len(scope['serviceKey']) <= 128 and
                re.fullmatch(r'^[A-Za-z0-9][A-Za-z0-9._-]*$', scope['serviceKey']) is not None and
                type(scope['registryInvocation']) is str and HEX64.fullmatch(scope['registryInvocation']) is not None)
        tx = transaction(request['transaction'])
        require(tx == expected_tx and type(request['trial']) is int and
                request['trial'] == expected_tx['serviceGeneration'] - 1)
        socket_value = exact(request['socket'], ('localAddress', 'localPort', 'remoteAddress', 'remotePort', 'inode', 'fds'))
        require(socket_value['localAddress'] == '127.0.0.1' and socket_value['remoteAddress'] == '127.0.0.1')
        safe_integer(socket_value['localPort'], 1, 65535)
        safe_integer(socket_value['remotePort'], 1, 65535)
        decimal(socket_value['inode'], True)
        fds = socket_value['fds']
        require(type(fds) is list and 1 <= len(fds) <= 16 and
                all(type(fd) is int and 0 <= fd <= (1 << 31) - 1 for fd in fds) and
                all(fds[index - 1] < fds[index] for index in range(1, len(fds))))
        safe_integer(request['ordinal'], 1, (1 << 31) - 1)
        response = exact(body['response'], ('stopExpectedAtNs', 'stopCommitment'))
        decimal(response['stopExpectedAtNs'])
        require(valid_hash(response['stopCommitment']))
        return
    require(operation == 'commitHandover' and expected_tx['operation'] == 'update')
    exact(body, ('expectedHeadSha256', 'point', 'transaction', 'delegationSha256', 'checkpointHeadFingerprint',
                 'checkpointFenceHeadSha256', 'predecessor', 'retirementFenceSha256'))
    require(valid_hash(body['expectedHeadSha256']) and body['point'] in ('R1', 'R2') and
            transaction(body['transaction']) == expected_tx and valid_hash(body['delegationSha256']) and
            valid_hash(body['checkpointHeadFingerprint']) and valid_hash(body['checkpointFenceHeadSha256']) and
            valid_hash(body['retirementFenceSha256']))
    predecessor = exact(body['predecessor'], ('unit', 'invocationId', 'pid', 'startTicks', 'cgroup'))
    require(type(predecessor['unit']) is str and CONTROLLER_UNIT.fullmatch(predecessor['unit']) is not None and
            type(predecessor['invocationId']) is str and HEX32.fullmatch(predecessor['invocationId']) is not None and
            type(predecessor['pid']) is int and 0 < predecessor['pid'] <= (1 << 31) - 1 and
            type(predecessor['startTicks']) is str and decimal(predecessor['startTicks'], True) and
            predecessor['cgroup'] == '/system.slice/' + predecessor['unit'])


def public_request(value, expected_sequence, config):
    exact(value, ('schemaVersion', 'sequence', 'operation', 'transactionId', 'transactionNonce',
                  'planBindingSha256', 'body'))
    require(type(value['schemaVersion']) is int and value['schemaVersion'] == 1 and
            type(value['sequence']) is int and value['sequence'] == expected_sequence and
            1 <= expected_sequence <= MAX_SEQUENCE and type(value['operation']) is str and
            value['operation'] in OPERATIONS and
            value['transactionId'] == config['transaction']['transactionId'] and
            value['transactionNonce'] == config['transaction']['transactionNonce'] and
            value['planBindingSha256'] == config['planBindingSha256'])
    validate_body(value['operation'], value['body'], config)
    return value


def wire_request(value, sender, config):
    return {'schemaVersion': 1, 'kind': 'request', 'bootId': config['bootId'], 'sender': sender,
            'transactionId': config['transaction']['transactionId'],
            'transactionNonce': config['transaction']['transactionNonce'],
            'planBindingSha256': config['planBindingSha256'], 'sequence': value['sequence'],
            'operation': value['operation'], 'body': value['body']}


def validate_wire_request(value, expected_sequence, config, sender_pid, sender_start):
    exact(value, ('schemaVersion', 'kind', 'bootId', 'sender', 'transactionId', 'transactionNonce',
                  'planBindingSha256', 'sequence', 'operation', 'body'))
    require(type(value['schemaVersion']) is int and value['schemaVersion'] == 1 and value['kind'] == 'request' and
            value['bootId'] == config['bootId'] and
            value['transactionId'] == config['transaction']['transactionId'] and
            value['transactionNonce'] == config['transaction']['transactionNonce'] and
            value['planBindingSha256'] == config['planBindingSha256'] and
            type(value['sequence']) is int and value['sequence'] == expected_sequence and
            type(value['operation']) is str and value['operation'] in OPERATIONS)
    sender = exact(value['sender'], ('unit', 'invocationId', 'pid', 'startTicks', 'cgroup'))
    expected = config['controller']
    require(sender['unit'] == expected['unit'] and sender['invocationId'] == expected['invocationId'] and
            sender['cgroup'] == expected['cgroup'] and type(sender['pid']) is int and
            sender_pid > 0 and sender['pid'] == sender_pid and
            sender['startTicks'] == str(sender_start))
    sender_details = validate_actor_process(expected, ROOT_UID, sender_pid, include_invocation=False)
    require(sender_details['startTicks'] == sender_start)
    validate_body(value['operation'], value['body'], config)
    return value


def validate_wire_response(value, request, config, expected_actor):
    require(type(value) is dict)
    common = ('schemaVersion', 'kind', 'bootId', 'sender', 'transactionId', 'transactionNonce',
              'planBindingSha256', 'sequence', 'operation')
    require(all(key in value for key in common))
    sender = exact(value['sender'], ('unit', 'invocationId', 'pid', 'startTicks', 'cgroup'))
    require(type(value['schemaVersion']) is int and value['schemaVersion'] == 1 and
            value['bootId'] == config['bootId'] and
            value['transactionId'] == config['transaction']['transactionId'] and
            value['transactionNonce'] == config['transaction']['transactionNonce'] and
            value['planBindingSha256'] == config['planBindingSha256'] and
            type(value['sequence']) is int and value['sequence'] == request['sequence'] and
            value['operation'] == request['operation'] and sender['unit'] == expected_actor['unit'] and
            sender['invocationId'] == expected_actor['invocationId'] and sender['cgroup'] == expected_actor['cgroup'] and
            type(sender['pid']) is int and sender['pid'] > 0 and type(sender['startTicks']) is str)
    decimal(sender['startTicks'], True)
    return sender


def public_response(value, sender, config, request):
    context = {'schemaVersion': 1, 'sequence': request['sequence'], 'operation': request['operation'],
               'transactionId': config['transaction']['transactionId'],
               'transactionNonce': config['transaction']['transactionNonce'],
               'planBindingSha256': config['planBindingSha256']}
    if value['kind'] == 'response':
        exact(value, ('schemaVersion', 'kind', 'bootId', 'sender', 'transactionId', 'transactionNonce',
                      'planBindingSha256', 'sequence', 'operation', 'body'))
        validate_json(value['body'])
        return {**context, 'body': value['body']}
    require(value['kind'] == 'response-chunk' and request['operation'] in STREAM_OPERATIONS)
    exact(value, ('schemaVersion', 'kind', 'bootId', 'sender', 'transactionId', 'transactionNonce',
                  'planBindingSha256', 'sequence', 'operation', 'part', 'offset', 'totalBytes', 'sha256', 'chunk'))
    return {**context, 'part': value['part'], 'offset': value['offset'], 'totalBytes': value['totalBytes'],
            'sha256': value['sha256'], 'chunk': value['chunk']}


def validate_chunk(value, request, config, expected_actor, part, offset, total, digest):
    sender = validate_wire_response(value, request, config, expected_actor)
    exact(value, ('schemaVersion', 'kind', 'bootId', 'sender', 'transactionId', 'transactionNonce',
                  'planBindingSha256', 'sequence', 'operation', 'part', 'offset', 'totalBytes', 'sha256', 'chunk'))
    require(value['kind'] == 'response-chunk' and request['operation'] in STREAM_OPERATIONS and
            value['part'] == part and type(value['part']) is int and
            0 <= value['part'] <= (MAX_CHAIN_BYTES + CHAIN_CHUNK_BYTES - 1) // CHAIN_CHUNK_BYTES and
            value['offset'] == offset and type(value['offset']) is int and value['offset'] == offset and
            type(value['totalBytes']) is int and 0 < value['totalBytes'] <= MAX_CHAIN_BYTES and
            (total is None or value['totalBytes'] == total) and valid_hash(value['sha256']) and
            (digest is None or value['sha256'] == digest) and type(value['chunk']) is str)
    try:
        chunk = base64.b64decode(value['chunk'], validate=True)
    except (ValueError, TypeError):
        raise Refused() from None
    maximum = MAX_CHAIN_BYTES if request['operation'] == 'readChain' else MAX_SAMPLE_FENCE_BYTES
    require(base64.b64encode(chunk).decode('ascii') == value['chunk'] and 0 < len(chunk) <= CHAIN_CHUNK_BYTES and
            len(value['chunk']) <= 4 * ((CHAIN_CHUNK_BYTES + 2) // 3) and
            offset + len(chunk) <= value['totalBytes'] <= maximum)
    return sender, chunk, value['totalBytes'], value['sha256']


def stopped(*_):
    # A second SIGTERM must not interrupt the removal of the socket.
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    sys.exit(1)


def server(config, own_details, own_sender):
    require(os.geteuid() == OBSERVER_UID and config['observer'] == {
        'unit': own_sender['unit'], 'invocationId': own_sender['invocationId'], 'cgroup': own_sender['cgroup']})
    try:
        os.stat(SOCKET_PATH, follow_symlinks=False)
        raise Refused()
    except FileNotFoundError:
        pass
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection = None
    bound = None
    # The observer stops this helper with SIGTERM. Hold it until the socket that
    # has to be removed is known.
    signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGTERM,))
    try:
        previous_umask = os.umask(0o177)
        try:
            listener.bind(SOCKET_PATH)
        finally:
            os.umask(previous_umask)
        bound = os.stat(SOCKET_PATH, follow_symlinks=False)
        signal.signal(signal.SIGTERM, stopped)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, (signal.SIGTERM,))
        require(stat.S_ISSOCK(bound.st_mode) and bound.st_uid == OBSERVER_UID and
                stat.S_IMODE(bound.st_mode) == 0o600)
        listener.listen(1)
        listener.settimeout(ACCEPT_TIMEOUT_SECONDS)
        connection, _address = listener.accept()
        peer_pid, peer_uid = peer_credentials(connection)
        require(peer_uid == ROOT_UID)
        peer_details = proc_identity(peer_pid, include_invocation=False)
        parent_pid = peer_details['parentPid']
        peer_ticks = peer_details['startTicks']
        controller = validate_actor_process(config['controller'], ROOT_UID, parent_pid, include_invocation=False)
        parent_ticks = controller['startTicks']
        require(peer_details['cgroup'] == config['controller']['cgroup'])
        reader = FrameReader(connection.fileno(), connection)
        sequence = 1
        while True:
            require(boot_id() == config['bootId'])
            current_peer = proc_identity(peer_pid, include_invocation=False)
            current_parent = validate_actor_process(config['controller'], ROOT_UID, parent_pid,
                                                    include_invocation=False)
            server_details = proc_identity(os.getpid())
            require(server_details['uid'] == OBSERVER_UID and server_details['cgroup'] == config['observer']['cgroup'] and
                    server_details['invocationId'] == config['observer']['invocationId'] and
                    current_peer['uid'] == ROOT_UID and current_peer['startTicks'] == peer_ticks and
                    current_peer['parentPid'] == parent_pid and current_peer['cgroup'] == config['controller']['cgroup'] and
                    current_parent['startTicks'] == parent_ticks and server_details['startTicks'] == own_details['startTicks'] and
                    server_details['parentPid'] == own_sender['pid'])
            request = reader.read(idle=True)
            if request is None:
                break
            validate_wire_request(request, sequence, config, parent_pid, parent_ticks)
            write_frame(1, request)
            if request['operation'] in STREAM_OPERATIONS:
                forward_stream_response(request, config, connection, own_sender)
            else:
                answer = FrameReader(0).read()
                require(answer is not None)
                sender = validate_wire_response(answer, request, config, config['observer'])
                require(answer['kind'] == 'response')
                sender_details = validate_actor_process(config['observer'], OBSERVER_UID, sender['pid'])
                require(sender == own_sender and str(sender_details['startTicks']) == sender['startTicks'] and
                        proc_stat(os.getpid())[0] == sender['pid'])
                public_response(answer, sender, config, request)
                write_frame(connection.fileno(), answer, connection)
            if sequence == MAX_SEQUENCE:
                break
            sequence += 1
    finally:
        try:
            # Raises if a SIGTERM is already waiting for its handler.
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
        finally:
            listener.close()
            if connection is not None:
                connection.close()
            if bound is not None:
                try:
                    current = os.stat(SOCKET_PATH, follow_symlinks=False)
                    if (current.st_dev, current.st_ino, current.st_uid, current.st_mode) == (
                            bound.st_dev, bound.st_ino, bound.st_uid, bound.st_mode):
                        os.unlink(SOCKET_PATH)
                except FileNotFoundError:
                    pass


def forward_stream_response(request, config, connection, observer_sender):
    offset = 0
    part = 0
    total = None
    expected_digest = None
    digest = hashlib.sha256()
    pipe_reader = FrameReader(0)
    while total is None or offset < total:
        answer = pipe_reader.read()
        require(answer is not None)
        sender, chunk, new_total, sha = validate_chunk(answer, request, config, config['observer'], part,
                                                       offset, total, expected_digest)
        details = validate_actor_process(config['observer'], OBSERVER_UID, sender['pid'])
        require(sender == observer_sender and str(details['startTicks']) == sender['startTicks'] and
                proc_stat(os.getpid())[0] == sender['pid'])
        total = new_total
        expected_digest = sha
        digest.update(chunk)
        write_frame(connection.fileno(), answer, connection)
        offset += len(chunk)
        part += 1
        require(part <= (MAX_CHAIN_BYTES + CHAIN_CHUNK_BYTES - 1) // CHAIN_CHUNK_BYTES)
    require(offset == total and digest.hexdigest() == expected_digest)


def client(config, own_details, own_sender):
    require(os.geteuid() == ROOT_UID)
    require(config['controller']['unit'] == own_sender['unit'] and
            config['controller']['invocationId'] == own_sender['invocationId'] and
            config['controller']['cgroup'] == own_sender['cgroup'])
    reader = FrameReader(0)
    connection = None
    pinned_peer = None
    sequence = 1
    try:
        while True:
            current = proc_identity(os.getpid())
            require(current['uid'] == ROOT_UID and current['cgroup'] == config['controller']['cgroup'] and
                    current['invocationId'] == config['controller']['invocationId'] and
                    current['startTicks'] == own_details['startTicks'] and current['parentPid'] == own_sender['pid'] and
                    str(proc_stat(own_sender['pid'])[1]) == own_sender['startTicks'] and boot_id() == config['bootId'])
            request_value = reader.read(idle=True)
            if request_value is None:
                break
            request_value = public_request(request_value, sequence, config)
            if connection is None:
                connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                connection.settimeout(FRAME_TIMEOUT_SECONDS)
                connection.connect(SOCKET_PATH)
                peer_pid, peer_uid = peer_credentials(connection)
                require(peer_uid == OBSERVER_UID)
                peer_details = proc_identity(peer_pid)
                observer_parent = validate_actor_process(config['observer'], OBSERVER_UID, peer_details['parentPid'])
                require(peer_details['cgroup'] == config['observer']['cgroup'] and
                        peer_details['invocationId'] == config['observer']['invocationId'] and
                        observer_parent['startTicks'] > 0)
                pinned_peer = (peer_pid, peer_details['startTicks'], peer_details['parentPid'], observer_parent['startTicks'])
            peer_pid, peer_ticks, observer_pid, observer_ticks = pinned_peer
            validate_helper_process(peer_pid, peer_ticks, OBSERVER_UID, config['observer'], observer_pid)
            require(proc_stat(observer_pid)[1] == observer_ticks and boot_id() == config['bootId'])
            wire = wire_request(request_value, own_sender, config)
            write_frame(connection.fileno(), wire, connection)
            if request_value['operation'] in STREAM_OPERATIONS:
                forward_client_stream_response(request_value, config, connection, peer_pid, peer_ticks, observer_pid,
                                               observer_ticks)
            else:
                answer = FrameReader(connection.fileno(), connection).read()
                require(answer is not None)
                sender = validate_wire_response(answer, wire, config, config['observer'])
                observer = validate_actor_process(config['observer'], OBSERVER_UID, sender['pid'])
                validate_helper_process(peer_pid, peer_ticks, OBSERVER_UID, config['observer'], observer_pid)
                # validate_helper_process proved the helper is the observer's child.
                require(sender['pid'] == observer_pid and observer['startTicks'] == observer_ticks and
                        sender['startTicks'] == str(observer_ticks))
                write_frame(1, public_response(answer, sender, config, request_value))
            if sequence == MAX_SEQUENCE:
                break
            sequence += 1
    finally:
        if connection is not None:
            connection.close()


def forward_client_stream_response(request, config, connection, peer_pid, peer_ticks, observer_pid, observer_ticks):
    offset = 0
    part = 0
    total = None
    expected_digest = None
    digest = hashlib.sha256()
    reader = FrameReader(connection.fileno(), connection)
    while total is None or offset < total:
        answer = reader.read()
        require(answer is not None)
        sender, chunk, new_total, sha = validate_chunk(answer, request, config, config['observer'], part,
                                                       offset, total, expected_digest)
        require(sender['pid'] == observer_pid and sender['startTicks'] == str(observer_ticks))
        observer = validate_actor_process(config['observer'], OBSERVER_UID, sender['pid'])
        validate_helper_process(peer_pid, peer_ticks, OBSERVER_UID, config['observer'], observer_pid)
        require(observer['startTicks'] == observer_ticks)
        total = new_total
        expected_digest = sha
        digest.update(chunk)
        public = public_response(answer, sender, config, request)
        write_frame(1, public)
        offset += len(chunk)
        part += 1
        require(part <= (MAX_CHAIN_BYTES + CHAIN_CHUNK_BYTES - 1) // CHAIN_CHUNK_BYTES)
    require(offset == total and digest.hexdigest() == expected_digest)


def main():
    require(sys.platform == 'linux' and sys.flags.isolated == 1 and sys.flags.no_site == 1)
    require(len(sys.argv) == 2 and sys.argv[1] in ('server', 'client'))
    role = sys.argv[1]
    require((role == 'server' and os.geteuid() == OBSERVER_UID) or
            (role == 'client' and os.geteuid() == ROOT_UID))
    credential_dir_fd, socket_dir_fd = secure_directories()
    try:
        config = load_credential(credential_dir_fd)
        details, sender = validate_runtime(config, role)
        if role == 'server':
            server(config, details, sender)
        else:
            try:
                socket_node = os.stat('observer.sock', dir_fd=socket_dir_fd, follow_symlinks=False)
                require(stat.S_ISSOCK(socket_node.st_mode) and socket_node.st_uid == OBSERVER_UID and
                        stat.S_IMODE(socket_node.st_mode) == 0o600)
            except FileNotFoundError:
                raise Refused() from None
            client(config, details, sender)
    finally:
        os.close(credential_dir_fd)
        os.close(socket_dir_fd)


if __name__ == '__main__':
    try:
        main()
    except (Refused, OSError, ValueError, OverflowError, TypeError, KeyError, IndexError, RecursionError,
            json.JSONDecodeError, UnicodeError):
        sys.stderr.write(CODE + '\n')
        sys.exit(1)
