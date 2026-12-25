import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { connect } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const sourceUrl = new URL('../linux-successor-observer-ipc.py', import.meta.url);
const source = await readFile(sourceUrl, 'utf8');
const CODE = 'LINUX_SUCCESSOR_OBSERVER_IPC_REFUSED';

test('IPC is an isolated Linux-only two-role bridge with fixed paths and no caller-selected location', () => {
  assert.match(source, /sys\.platform == 'linux' and sys\.flags\.isolated == 1 and sys\.flags\.no_site == 1/);
  assert.match(source, /len\(sys\.argv\) == 2 and sys\.argv\[1\] in \('server', 'client'\)/);
  assert.match(source, /SOCKET_PATH = '\/run\/gjc-successor\/control\/observer\.sock'/);
  assert.match(source, /CREDENTIAL_DIRECTORY = 'observer-ipc'/);
  assert.match(source, /CREDENTIAL_FILE = 'credential\.json'/);
  assert.match(source, /CREDENTIAL_PATH = f'\/run\/\{SUCCESSOR_DIRECTORY\}\/\{CREDENTIAL_DIRECTORY\}\/\{CREDENTIAL_FILE\}'/);
  assert.match(source, /MAX_FRAME_BYTES = 65536/);
  assert.doesNotMatch(source.replaceAll("'/system.slice/'", "''"), /\b(?:subprocess|Popen|execv|execl|system)\b/);
});

test('credentials and process identities are fixed to the approved transaction and plan binding', () => {
  assert.match(source, /'schemaVersion', 'planBindingSha256', 'bootId', 'transaction', 'controller', 'observer'/);
  assert.match(source, /stat\.S_IMODE\(before\.st_mode\) == 0o640/);
  assert.match(source, /CREDENTIAL_DIRECTORY, ROOT_UID, OBSERVER_UID, 0o750/);
  assert.match(source, /'control', OBSERVER_UID, mode=0o700/);
  assert.match(source, /getsockopt\(socket\.SOL_SOCKET, socket\.SO_PEERCRED/);
  assert.match(source, /listener\.listen\(1\)/);
  assert.match(source, /connection, _address = listener\.accept\(\)/);
  assert.match(source, /FRAME_TIMEOUT_SECONDS = 15\.0/);
  assert.match(source, /ACCEPT_TIMEOUT_SECONDS = 120\.0/);
  assert.equal(source.match(/reader\.read\(idle=True\)/g).length, 2);
  assert.match(source, /'startTicks': start_ticks/);
  assert.match(source, /'cgroup': cgroup, 'invocationId': invocation/);
  assert.match(source, /sequence = 1/);
  assert.match(source, /value\['sequence'\] == expected_sequence/);
  assert.match(source, /value\['transactionNonce'\] == config\['transaction'\]\['transactionNonce'\]/);
  assert.match(source, /value\['planBindingSha256'\] == config\['planBindingSha256'\]/);
});

test('the command surface and per-operation bodies are exact and transaction-bound', () => {
  assert.match(source.replaceAll(/\n\s+/g, ' '), /OPERATIONS = frozenset\(\('recordStop', 'retire', 'sampleFence', 'readChain', 'commitHandover', 'stepFence', 'checkpoint', 'publicationRevalidation'\)\)/);
  assert.match(source, /exact\(body, \('request', 'response', 'observerMac'\)\)/);
  assert.match(source, /exact\(body, \('stopCommitment', 'journal'\)\)/);
  assert.match(source, /body\['point'\] == config\['stopPoint'\]/);
  assert.match(source, /'expectedHeadSha256', 'point', 'transaction', 'delegationSha256'/);
  assert.match(source, /'checkpointFenceHeadSha256', 'predecessor', 'retirementFenceSha256'/);
  assert.match(source, /request\['trial'\] == expected_tx\['serviceGeneration'\] - 1/);
  assert.match(source, /tx == expected_tx/);
});

test('large sample fences and chains use bounded ordered SHA-256 chunks', () => {
  assert.match(source, /MAX_CHAIN_BYTES = 256 \* 1024 \* 1024/);
  assert.match(source, /MAX_SAMPLE_FENCE_BYTES = 20 \* 1024 \* 1024/);
  assert.match(source, /CHAIN_CHUNK_BYTES = 45 \* 1024/);
  assert.match(source, /request\['operation'\] in STREAM_OPERATIONS/);
  assert.match(source, /value\['part'\] == part/);
  assert.match(source, /value\['offset'\] == offset/);
  assert.match(source, /digest\.hexdigest\(\) == expected_digest/);
});

// Runs the module's own functions. Only the reading of a process from /proc is
// replaced, because it needs the accounts and units of a guest, and the frame
// timeout is shortened.
const BEHAVIOUR = String.raw`
import base64, copy, hashlib, importlib.util, json, os, sys
spec = importlib.util.spec_from_file_location('ipc', sys.argv[1])
ipc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ipc)
H, N = 'a' * 64, 'b' * 32
actor = lambda unit, invocation: {'unit': unit, 'invocationId': invocation, 'cgroup': '/system.slice/' + unit}
credential = {'schemaVersion': 1, 'planBindingSha256': H, 'bootId': 'a1b2c3d4-0102-0304-0506-0708090a0b0c', 'stopPoint': 'R1',
    'transaction': {'serviceGeneration': 2, 'operation': 'update', 'transactionId': 'tx-update', 'transactionNonce': N},
    'controller': actor('gjc-successor-controller-2-update.service', '1' * 32),
    'observer': actor('gjc-successor-observer.service', '2' * 32)}
failures = []

def outcome(call):
    try:
        call()
        return 'accepted'
    except ipc.Refused:
        return 'refused'

def check(label, expected, call):
    actual = outcome(call)
    if actual != expected:
        failures.append(f'{label}: {actual}')

def changed(value, path, new):
    result = copy.deepcopy(value)
    target = result
    for key in path[:-1]:
        target = target[key]
    if new is KeyError:
        del target[path[-1]]
    else:
        target[path[-1]] = new
    return result

check('credential', 'accepted', lambda: ipc.validate_credential(credential))
for path, new in [(('schemaVersion',), True), (('schemaVersion',), 2), (('planBindingSha256',), H.upper()), (('bootId',), 'x'),
                  (('stopPoint',), 'R3'), (('extra',), 1), (('transaction', 'serviceGeneration'), 1),
                  (('transaction', 'transactionNonce'), N + 'b'),
                  (('controller', 'cgroup'), '/system.slice/other.service'), (('observer',), credential['controller']),
                  (('controller', 'invocationId'), KeyError)]:
    check(f'credential {path} {new!r}', 'refused', lambda: ipc.validate_credential(changed(credential, path, new)))
rollback = changed(credential, ('transaction', 'operation'), 'rollback')
check('R1 outside an update', 'refused', lambda: ipc.validate_credential(rollback))
plain = changed(rollback, ('stopPoint',), 'none')
check('a rollback without a stop point', 'accepted', lambda: ipc.validate_credential(plain))
check('a transaction named recover', 'refused', lambda: ipc.validate_credential(changed(plain, ('transaction', 'operation'), 'recover')))

position = {'sequence': 36, 'serviceGeneration': 2, 'transactionId': 'tx-update', 'transactionNonce': N, 'ordinal': 1,
            'action': 'reserve', 'substep': 'intent'}
artifact = {'manifestFingerprint': H, 'releaseTreeFingerprint': H, 'bindingFingerprint': H}
stop = {'request': {'schemaVersion': 1, 'operation': 'stop-expect', 'trial': 1, 'ordinal': 1, 'challenge': H,
        'transaction': credential['transaction'],
        'scope': {'guest': 'gjc-issue240-successor', 'machineId': N, 'bootId': credential['bootId'], 'serviceKey': 'key',
                  'registryInvocation': H},
        'socket': {'localAddress': '127.0.0.1', 'localPort': 1, 'remoteAddress': '127.0.0.1', 'remotePort': 2, 'inode': '9', 'fds': [4, 7]}},
    'response': {'stopExpectedAtNs': '1', 'stopCommitment': H}, 'observerMac': H}
bodies = {
    'sampleFence': {}, 'readChain': {},
    'retire': {'stopCommitment': H, 'journal': {'head': {}, 'tail': [{}, {}, {}, {}], 'pending': None}},
    'stepFence': {'nextEntryPosition': position, 'previousJournalFingerprint': H},
    'checkpoint': {'point': 'R1', 'headFingerprint': H},
    'publicationRevalidation': {'reservationFingerprint': H, 'current': artifact, 'candidate': artifact},
    'recordStop': stop,
    'commitHandover': {'expectedHeadSha256': H, 'point': 'R1', 'transaction': credential['transaction'], 'delegationSha256': H,
        'checkpointHeadFingerprint': H, 'checkpointFenceHeadSha256': H, 'retirementFenceSha256': H,
        'predecessor': {**credential['controller'], 'pid': 81, 'startTicks': '900'}},
}
if set(bodies) != ipc.OPERATIONS:
    failures.append('operations without a body here')
for operation, body in bodies.items():
    check(operation, 'accepted', lambda: ipc.validate_body(operation, body, credential))
    check(f'{operation} with a further field', 'refused', lambda: ipc.validate_body(operation, {**body, 'extra': 1}, credential))
for operation, path, new in [
        ('retire', ('journal', 'pending'), {}), ('retire', ('journal', 'tail'), [{}, {}, {}]),
        ('stepFence', ('nextEntryPosition', 'transactionId'), 'tx-other'), ('stepFence', ('nextEntryPosition', 'serviceGeneration'), 3),
        ('stepFence', ('nextEntryPosition', 'serviceGeneration'), 2.0), ('stepFence', ('nextEntryPosition', 'substep'), 'done'),
        ('checkpoint', ('point',), 'R2'), ('publicationRevalidation', ('candidate', 'bindingFingerprint'), 'x'),
        ('recordStop', ('request', 'trial'), 2), ('recordStop', ('request', 'scope', 'bootId'), 'x'),
        ('recordStop', ('request', 'transaction', 'transactionNonce'), 'c' * 32), ('recordStop', ('request', 'socket', 'fds'), [7, 4]),
        ('recordStop', ('observerMac',), 'x'), ('commitHandover', ('transaction', 'transactionId'), 'tx-other'),
        ('commitHandover', ('predecessor',), {**credential['observer'], 'pid': 81, 'startTicks': '900'}),
        ('commitHandover', ('predecessor', 'pid'), 0)]:
    check(f'{operation} {path} {new!r}', 'refused', lambda: ipc.validate_body(operation, changed(bodies[operation], path, new), credential))

request = {'schemaVersion': 1, 'sequence': 1, 'operation': 'readChain', 'transactionId': 'tx-update', 'transactionNonce': N,
           'planBindingSha256': H, 'body': {}}
check('request', 'accepted', lambda: ipc.public_request(copy.deepcopy(request), 1, credential))
check('request out of order', 'refused', lambda: ipc.public_request(copy.deepcopy(request), 2, credential))
for path, new in [(('operation',), 'exec'), (('transactionId',), 'tx-other'), (('transactionNonce',), 'c' * 32),
                  (('planBindingSha256',), 'c' * 64), (('sequence',), True), (('body',), {'path': '/tmp'})]:
    check(f'request {path}', 'refused', lambda: ipc.public_request(changed(request, path, new), 1, credential))

# The sender in a frame must be the peer that the socket named.
process = {'pid': 81, 'parentPid': 1, 'startTicks': 900, 'uid': 0, 'cgroup': credential['controller']['cgroup'], 'invocationId': '1' * 32}
looked_up = []
def from_proc(pid, include_invocation=True):
    looked_up.append(pid)
    return dict(process)
ipc.proc_identity = from_proc
sender = {**credential['controller'], 'pid': 81, 'startTicks': '900'}
wire = ipc.wire_request(request, sender, credential)
check('wire request', 'accepted', lambda: ipc.validate_wire_request(copy.deepcopy(wire), 1, credential, 81, 900))
if looked_up != [81]:
    failures.append(f'process lookup {looked_up}')
for key, other in [('uid', 1001), ('cgroup', credential['observer']['cgroup'])]:
    kept, process[key] = process[key], other
    check(f'a live process with another {key}', 'refused', lambda: ipc.validate_wire_request(copy.deepcopy(wire), 1, credential, 81, 900))
    process[key] = kept
process['invocationId'] = '3' * 32
check('a live process of another invocation', 'refused', lambda: ipc.validate_actor_process(credential['controller'], 0, 81))
process['invocationId'] = '1' * 32
for path, new in [(('kind',), 'response'), (('sender', 'pid'), 82), (('sender', 'startTicks'), '901'),
                  (('sender', 'unit'), 'gjc-successor-observer.service'), (('sender', 'invocationId'), '3' * 32), (('bootId',), 'x'),
                  (('sender', 'cgroup'), credential['observer']['cgroup']), (('transactionId',), 'tx-other'),
                  (('transactionNonce',), 'c' * 32), (('planBindingSha256',), 'c' * 64), (('sequence',), 2), (('operation',), 'exec')]:
    check(f'wire request {path}', 'refused', lambda: ipc.validate_wire_request(changed(wire, path, new), 1, credential, 81, 900))
check('a peer that was replaced', 'refused', lambda: ipc.validate_wire_request(copy.deepcopy(wire), 1, credential, 81, 901))
replaced = changed(wire, ('sender', 'startTicks'), '901')
check('a live process with another start time', 'refused', lambda: ipc.validate_wire_request(replaced, 1, credential, 81, 901))

payload = os.urandom(ipc.CHAIN_CHUNK_BYTES + 10)
observer = {**credential['observer'], 'pid': 70, 'startTicks': '800'}
context = {key: wire[key] for key in ('schemaVersion', 'bootId', 'transactionId', 'transactionNonce', 'planBindingSha256', 'sequence', 'operation')}
digest = hashlib.sha256(payload).hexdigest()
chunk = lambda part, offset, raw: {**context, 'kind': 'response-chunk', 'sender': observer, 'part': part, 'offset': offset,
    'totalBytes': len(payload), 'sha256': digest, 'chunk': base64.b64encode(raw).decode()}
first, second = chunk(0, 0, payload[:ipc.CHAIN_CHUNK_BYTES]), chunk(1, ipc.CHAIN_CHUNK_BYTES, payload[ipc.CHAIN_CHUNK_BYTES:])
read = lambda value, part, offset, total=None, sha=None: ipc.validate_chunk(value, wire, credential, credential['observer'], part, offset, total, sha)
check('first part', 'accepted', lambda: read(first, 0, 0))
check('second part', 'accepted', lambda: read(second, 1, ipc.CHAIN_CHUNK_BYTES, len(payload), digest))
check('a part out of order', 'refused', lambda: read(changed(first, ('part',), 1), 0, 0))
check('a part at another offset', 'refused', lambda: read(changed(first, ('offset',), 1), 0, 0))
check('another digest later', 'refused', lambda: read(second, 1, ipc.CHAIN_CHUNK_BYTES, len(payload), H))
check('another length later', 'refused', lambda: read(second, 1, ipc.CHAIN_CHUNK_BYTES, len(payload) + 1, digest))
for path, new in [(('chunk',), '!'), (('chunk',), ''), (('totalBytes',), ipc.MAX_CHAIN_BYTES + 1), (('totalBytes',), 5),
                  (('sender', 'unit'), credential['controller']['unit'])]:
    check(f'chunk {path} {new!r}', 'refused', lambda: read(changed(first, path, new), 0, 0))

for raw, expected in [(b'{"a":1}', 'accepted'), (b'{"a": 1}', 'refused'), (b'{"a":1,"a":1}', 'refused'), (b'{"b":1,"a":1}', 'refused'),
                      (b'{"a":NaN}', 'refused'), (b'{"a":1.5}', 'refused'), (b'\xff', 'refused'), (b'', 'refused'),
                      (b'[' * 48 + b']' * 48, 'accepted'), (b'[' * 60 + b']' * 60, 'refused'), (b'[' * 5000, 'refused'), (b'"' + b'x' * ipc.MAX_FRAME_BYTES + b'"', 'refused')]:
    check(f'frame {raw[:20]!r}', expected, lambda: ipc.parse_canonical(raw))
print(json.dumps(failures))
`;
const FRAMES = String.raw`
import importlib.util, json, socket, sys
spec = importlib.util.spec_from_file_location('ipc', sys.argv[1])
ipc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ipc)

def framed(raw, close=True):
    left, right = socket.socketpair()
    with left, right:
        left.sendall(raw)
        if close:
            left.shutdown(socket.SHUT_WR)
        reader = ipc.FrameReader(right.fileno(), right)
        try:
            return [reader.read(idle=True), reader.read(idle=True)]
        except ipc.Refused:
            return 'refused'

result = {'two': framed(b'{"a":1}\n{"b":2}\n'), 'one': framed(b'{"a":1}\n'), 'cut': framed(b'{"a":1}\n{"b"')}
ipc.FRAME_TIMEOUT_SECONDS = 0.05
result['unfinished'] = framed(b'{"a":1}\n{"b"', close=False)
print(json.dumps(result))
`;
// Runs the real server() on a socket in a test directory. The account, the limit
// and the reading of processes are replaced; "serving" is printed before each
// wait for a request. argv: module, socket path, seconds to wait for a connection.
const SERVER = String.raw`
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location('ipc', sys.argv[1])
ipc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ipc)
ipc.SOCKET_PATH = sys.argv[2]
ipc.ACCEPT_TIMEOUT_SECONDS = float(sys.argv[3])
ipc.OBSERVER_UID = ipc.ROOT_UID = os.geteuid()
actor = lambda name: {'unit': name + '.service', 'invocationId': '1' * 32, 'cgroup': '/' + name}
config = {'bootId': 'boot', 'observer': actor('observer'), 'controller': actor('controller')}

def identity(pid, include_invocation=True):
    own = pid == os.getpid()
    return {**config['observer' if own else 'controller'], 'uid': os.geteuid(), 'startTicks': 1, 'parentPid': 1}

def boot_id():
    print('serving', flush=True)
    return 'boot'

ipc.proc_identity = identity
ipc.validate_actor_process = lambda actor, uid, pid, include_invocation=True: {'startTicks': 1}
ipc.boot_id = boot_id
try:
    ipc.server(config, {'startTicks': 1}, {**config['observer'], 'pid': 1, 'startTicks': '1'})
except (ipc.Refused, OSError):
    sys.exit(3)
`;
const python = process.platform === 'win32' ? 'python' : '/usr/bin/python3';
const noPython = spawnSync(python, ['-I', '-S', '-c', ''], { windowsHide: true }).status === 0 ? false : 'requires Python 3';

function runPython(input) {
  const run = spawnSync(python, ['-I', '-S', '-B', '-', fileURLToPath(sourceUrl)],
    { input, encoding: 'utf8', timeout: 30_000, windowsHide: true });
  assert.ifError(run.error);
  assert.equal(run.status, 0, run.stderr);
  return JSON.parse(run.stdout);
}

test('credential, request, sender, chunk and frame checks accept the valid form and refuse the listed changes', { skip: noPython }, () => {
  assert.deepEqual(runPython(BEHAVIOUR), []);
});

test('the frame reader separates frames and refuses a cut or unfinished one',
  { skip: noPython || (process.platform === 'win32' ? 'selects on socket descriptors' : false) }, () => {
    assert.deepEqual(runPython(FRAMES), { two: [{ a: 1 }, { b: 2 }], one: [{ a: 1 }, null], cut: 'refused', unfinished: 'refused' });
  });

async function startServer(t, seconds) {
  const directory = await mkdtemp(join(tmpdir(), 'gjc-observer-ipc-'));
  const socket = join(directory, 'observer.sock');
  const child = spawn(python, ['-I', '-S', '-B', '-c', SERVER, fileURLToPath(sourceUrl), socket, String(seconds)],
    { stdio: ['ignore', 'pipe', 'inherit'] });
  const exited = once(child, 'exit');
  t.after(async () => {
    child.kill('SIGKILL');
    await exited;
    await rm(directory, { recursive: true });
  });
  const ended = async () => {
    const [code, signal] = await Promise.race([exited, delay(10_000, ['still running', null], { ref: false })]);
    return { code, signal, socket: existsSync(socket) };
  };
  return { child, socket, ended };
}
const linuxPython = { skip: noPython || (process.platform === 'linux' ? false : 'requires Linux sockets and signals') };

test('a server that nobody connects to ends by itself and removes its socket', linuxPython, async (t) => {
  const { ended } = await startServer(t, 0.2);
  assert.deepEqual(await ended(), { code: 3, signal: null, socket: false });
});

test('a stopped server removes its socket, before and after a controller connects', linuxPython, async (t) => {
  for (const connected of [false, true]) {
    const { child, socket, ended } = await startServer(t, 60);
    for (let tries = 0; !existsSync(socket); tries += 1) {
      assert.ok(tries < 200, 'the server never listened');
      await delay(50);
    }
    if (connected) {
      const serving = once(child.stdout, 'data');
      // The socket file exists shortly before the server listens on it.
      for (let tries = 0; ; tries += 1) {
        const client = connect(socket);
        t.after(() => client.destroy());
        try { await once(client, 'connect'); break; } catch (error) {
          assert.ok(error.code === 'ECONNREFUSED' && tries < 200, error.code);
          await delay(50);
        }
      }
      await serving;
    }
    child.kill('SIGTERM');
    assert.deepEqual(await ended(), { code: 1, signal: null, socket: false }, `connected: ${connected}`);
  }
});

test('a path or command argument is rejected before credential or socket access', { skip: process.platform !== 'linux' }, () => {
  const scriptPath = fileURLToPath(sourceUrl);
  for (const args of [
    ['-I', '-S', scriptPath, 'client', '/tmp/alternate.sock'],
    ['-I', '-S', scriptPath, 'server', '/bin/sh'],
  ]) {
    const result = spawnSync('/usr/bin/python3', args, { encoding: 'utf8', timeout: 5_000, maxBuffer: 4_096 });
    assert.ifError(result.error);
    assert.equal(result.status, 1);
    assert.equal(result.stdout, '');
    assert.equal(result.stderr, `${CODE}\n`);
  }
});
