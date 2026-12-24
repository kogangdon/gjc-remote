import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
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
  assert.match(source, /ACCEPT_TIMEOUT_SECONDS = 60\.0/);
  assert.match(source, /'startTicks': start_ticks/);
  assert.match(source, /'cgroup': cgroup, 'invocationId': invocation/);
  assert.match(source, /sequence = 1/);
  assert.match(source, /value\['sequence'\] == expected_sequence/);
  assert.match(source, /value\['transactionNonce'\] == config\['transaction'\]\['transactionNonce'\]/);
  assert.match(source, /value\['planBindingSha256'\] == config\['planBindingSha256'\]/);
});

test('the command surface and per-operation bodies are exact and transaction-bound', () => {
  assert.match(source, /OPERATIONS = frozenset\(\('recordStop', 'retire', 'sampleFence', 'readChain', 'commitHandover'\)\)/);
  assert.match(source, /exact\(body, \('request', 'response', 'observerMac'\)\)/);
  assert.match(source, /exact\(body, \('stopCommitment',\)\)/);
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
