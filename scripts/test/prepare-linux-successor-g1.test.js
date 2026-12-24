import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const source = await readFile(new URL('../prepare-linux-successor-g1.sh', import.meta.url), 'utf8');
const between = (start, end) => {
  const first = source.indexOf(start);
  const last = source.indexOf(end, first + start.length);
  assert.ok(first >= 0 && last > first, `missing source section ${start}`);
  return source.slice(first, last);
};

test('prepare is tuple-pinned, non-root, and separate from fixed-stage execution', () => {
  const prepare = between('prepare_candidate() {', '\nrequire_tool() {');
  assert.match(source, /readonly generation=\/opt\/gjc-first-install\/g003-first-install-v1/);
  assert.match(source, /readonly setup=\/etc\/gjc-first-install\/g003-first-install-v1/);
  assert.match(source, /gjc-240-b-s2-01\|gjc-240-b-s1a-01\|gjc-240-b-s1b-01\)/);
  assert.match(source, /\/bin\/bash -p SCRIPT run GUEST MACHINE_ID BOOT_ID REVIEW_SHA256/);
  assert.match(source, /prepare-linux-successor-g1\.sh run GUEST MACHINE_ID BOOT_ID REVIEW_SHA256/);
  assert.match(prepare, /local guest=\$1 machine_id=\$2 boot_id=\$3/);
  assert.match(prepare, /fixed_guest "\$guest" "\$machine_id" "\$boot_id"/);
  assert.match(prepare, /\[\[ \$UID == 1000 && \$EUID == 1000 \]\]/);
  assert.match(prepare, /! -e \$candidate && ! -L \$candidate/);
  assert.match(prepare, /node "\$verifier" prepare --output "\$candidate" --inputs "\$inputs"/);
  assert.match(prepare, /node "\$verifier" inspect-stage --candidate "\$candidate"/);
  assert.doesNotMatch(prepare, /run_g1|install-linux\.sh|systemd-run/);
});

test('run repeats the external tuple-pinned preflight and refuses all stage reuse', () => {
  const run = between('run_g1() {', '\nmain() {');
  const launch = run.indexOf('/usr/bin/systemd-run --quiet --wait --pipe');
  assert.ok(launch > 0);
  for (const gate of ['preflight_g1 "$guest" "$machine_id" "$boot_id" "$review_sha"',
    'unit_is_current "$registry_unit" "$registry_invocation" "$registry_pid" "$registry_ticks"',
    'unit_is_current "$observer_unit" "$observer_invocation" "$observer_pid" "$observer_ticks"',
    'load_state == not-found', 'set -C']) {
    const position = run.indexOf(gate);
    assert.ok(position >= 0 && position < launch, `G1 must gate on ${gate} before dispatch`);
  }
  assert.match(source, /\[\[ ! -e \$attempt && ! -L \$attempt \]\] \|\| refuse/);
  assert.match(source, /! -e \$setup\/g1-install\.stdout[\s\S]*?! -e \$setup\/g1-install\.stderr/);
  assert.match(run, /BindsTo=\$registry_unit \$observer_unit/);
  assert.match(run, /After=\$registry_unit \$observer_unit/);
  assert.match(run, /"\$launcher" "\$copy_sha" "\$registry_pid" "\$scope" "\$environment_sha"/);
  assert.doesNotMatch(run, /gjc-remote-service\s+install|pidfd|SIGTERM/);
  assert.doesNotMatch(run, /--property=RemainAfterExit=yes/);
});

test('readiness and review are externally pinned and matched to trusted journal/systemd state', () => {
  const readiness = between('unit_is_current() {', '\nrun_g1() {');
  assert.ok(source.includes('/run/gjc-successor/observer/ready.json'));
  for (const required of [
    'machineId',
    'gjc-first-install-registry.service',
    'gjc-successor-observer.service',
    'initialJournalCursor',
    'startTicks',
    'scopeFingerprint',
    'InvocationID',
    'NRestarts',
    'Restart',
    'ControlGroup',
    '/usr/bin/journalctl',
    '--boot="$boot_hex"',
    'row.get("_SYSTEMD_UNIT") != unit',
    'row.get("_SYSTEMD_INVOCATION_ID") != invocation',
    'row.get("_MACHINE_ID") != machine_id',
    'row.get("_BOOT_ID") != boot_id',
    'gjc-successor-registry-ready:',
    'authority["scopeFingerprint"] != review["scopeFingerprint"]',
    'object_pairs_hook=pairs',
    'review_sha',
  ]) assert.ok(readiness.includes(required), `missing readiness check ${required}`);
  for (const path of ['/proc/sys/kernel/hostname', '/etc/hostname', '/etc/machine-id', '/proc/sys/kernel/random/boot_id']) {
    assert.ok(source.includes(path), `missing guest identity source ${path}`);
  }
  assert.match(readiness, /protected_file "\$readiness" 400/);
  assert.match(readiness, /protected_file "\$review" 400/);
  assert.match(readiness, /review\["decision"\] != "approved"/);
  assert.match(readiness, /python3 -I -S/);
  assert.match(readiness, /65536/);
  assert.doesNotMatch(readiness, /"\$runtime_node"\s+-e/);
  assert.match(source, /review\["guest"\] != guest or review\["machineId"\] != machine_id or review\["bootId"\] != boot_id/);
  assert.match(source, /readonly runtime_node_sha256=e9808148eec2028d0274b28cd495aa871c8d0b4982a1f600187664e903f98d0f/);
  assert.match(source, /stage_copy_sha256\(\)/);
  assert.match(source.replaceAll(/\\\n\s*/g, ''), /--format=gnu --mtime=@0 --owner=0 --group=0 --numeric-owner/);
  assert.match(source, /acl_is_exact "\$environment_path"/);
  assert.match(source, /review\["environmentPath"\] != environment_path/);
  assert.match(source, /acl_is_exact "\$authority"/);
  assert.match(source, /stat -c '%u:%g:%a:%h'/);
  assert.doesNotMatch(source, /stat -c '%F/);
});

test('only the existing install-linux.sh path consumes the reviewed G1 handoff', () => {
  assert.match(source, /readonly launcher=\$controller\/native-control\/scripts\/install-linux\.sh/);
  assert.match(source, /readonly launcher_sha256=b2cb9af5c06f82cf676714a0ea4430d59571ba66eb893da43c22fe52412ab90c/);
  assert.match(source, /--unit="\$unit" --service-type=exec --expand-environment=no/);
  assert.doesNotMatch(source, /--property=RemainAfterExit=yes/);
  assert.match(source, /< "\$request" > "\$setup\/g1-install\.stdout" 2> "\$setup\/g1-install\.stderr"/);
  assert.doesNotMatch(source, /native-control\/src\/service-entrypoint\.js|gjc-remote-service\s+install|stop\.py|dispatch\.py/);
});
