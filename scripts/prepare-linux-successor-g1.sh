#!/bin/bash -p
# G1 guest-local gate. The host must validate its gate digest, then invoke
# `/bin/bash -p SCRIPT run GUEST MACHINE_ID BOOT_ID REVIEW_SHA256` with the
# independently pinned values. `preflight` is read-only and never executes
# candidate code. `run` repeats preflight and consumes the fixed stage once.
#
# Only these new guests are in scope: gjc-240-b-s2-02, gjc-240-b-s1a-02, and
# gjc-240-b-s1b-01. Preparation is separate:
# `prepare GUEST MACHINE_ID BOOT_ID --inputs ABSOLUTE_INPUTS --output NEW_PATH`.
# It requires Linux x64, systemd PID 1, management UID/GID 1000, Node 26.12.1,
# a reviewed offline input bundle, this checkout's existing verifier, and
# /usr/bin/{cmp,dirname,uname}, /bin/pwd.
#
# Preflight/run require root, already provisioned isolated accounts, the empty
# work, home and log directories of the daemon (997:988 0700, no other ACL), the
# protected G1 stage and /etc setup, request.json and service-authority.json,
# active registry/observer units, and externally installed review/readiness
# records. Neither record is created here. Required tools are GNU bash/find,
# GNU tar, coreutils (sort, sha256sum, stat, cmp, hostname, uname), GNU awk,
# getent/id, getfacl, journalctl, systemctl/systemd-run, and /usr/bin/python3.
# Runtime node is
# treated as data only; its fixed SHA256 and the full stage GNU-tar commitment
# are checked before any candidate executable could run.
#
# Readiness contract: root:root 0400 JSON at /run/gjc-successor/observer/ready.json
# with exactly schemaVersion=1, kind="gjc-successor-g1-readiness", bootId,
# registry{unit,invocationId,pid,startTicks,scopeFingerprint,
# initialJournalCursor}, observer{unit,invocationId,pid,startTicks}. Its cursor
# must name the trusted journal row with the matching ready MESSAGE and fields.
# Review contract: root:root 0400 JSON at the fixed setup path with exactly
# schemaVersion=1, kind="gjc-first-install-g1-independent-review",
# decision="approved", guest, machineId, bootId, reviewer, candidateSha256,
# copySha256, requestSha256, launcherSha256, scopeFingerprint, environmentPath,
# environmentSha256. An independent reviewer/operator provisions it after
# checking these exact bytes. The passed REVIEW_SHA256 pins the entire receipt.

if [[ ${BASH_SOURCE[0]} != "$0" || ${#BASH_SOURCE[@]} != 1 ]] || (return 0 2>/dev/null); then
    return 64 || exit 64
fi
set -euo pipefail
umask 077
export LC_ALL=C

readonly generation=/opt/gjc-first-install/g003-first-install-v1
readonly controller=$generation/controller
readonly launcher=$controller/native-control/scripts/install-linux.sh
readonly runtime_node=$controller/runtime/bin/node
readonly setup=/etc/gjc-first-install/g003-first-install-v1
readonly request=$setup/request.json
readonly authority=$setup/service-authority.json
readonly review=$setup/g1-review.json
readonly attempt=$setup/install-attempt
readonly readiness=/run/gjc-successor/observer/ready.json
readonly registry_unit=gjc-first-install-registry.service
readonly observer_unit=gjc-successor-observer.service
readonly launcher_sha256=b2cb9af5c06f82cf676714a0ea4430d59571ba66eb893da43c22fe52412ab90c
readonly runtime_node_sha256=e9808148eec2028d0274b28cd495aa871c8d0b4982a1f600187664e903f98d0f
readonly hash_re='^[a-f0-9]{64}$'
readonly boot_re='^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$'

refuse() {
    printf '%s\n' 'Refusing G1: fixed guest, reviewed inputs, protected stage, and live readiness are required.' >&2
    exit 1
}

usage() {
    printf '%s\n' \
        'Usage: prepare-linux-successor-g1.sh prepare GUEST MACHINE_ID BOOT_ID --inputs ABSOLUTE_INPUTS --output NEW_ABSOLUTE_CANDIDATE' \
        '       prepare-linux-successor-g1.sh preflight GUEST MACHINE_ID BOOT_ID REVIEW_SHA256' \
        '       prepare-linux-successor-g1.sh run GUEST MACHINE_ID BOOT_ID REVIEW_SHA256' >&2
    exit 64
}

fixed_guest() {
    local guest=$1 machine_id=$2 boot_id=$3 actual_kernel_hostname actual_file_machine actual_boot
    case "$guest" in
        gjc-240-b-s2-02|gjc-240-b-s1a-02|gjc-240-b-s1b-01) ;;
        *) refuse ;;
    esac
    [[ $machine_id =~ ^[a-f0-9]{32}$ && $boot_id =~ $boot_re ]] || refuse
    protected_directory /etc
    protected_file /etc/machine-id
    /usr/bin/cmp -s -- /etc/machine-id <(printf '%s\n' "$machine_id") || refuse
    [[ -f /proc/1/comm && $(</proc/1/comm) == systemd ]] || refuse
    [[ -f /proc/sys/kernel/hostname && -f /etc/hostname && ! -L /etc/hostname &&
       -f /etc/machine-id && ! -L /etc/machine-id && -f /proc/sys/kernel/random/boot_id ]] || refuse
    actual_kernel_hostname=$(</proc/sys/kernel/hostname)
    actual_file_machine=$(</etc/machine-id)
    actual_boot=$(</proc/sys/kernel/random/boot_id)
    [[ $actual_kernel_hostname == "$guest" && $actual_file_machine == "$machine_id" && $actual_boot == "$boot_id" ]] || refuse
    /usr/bin/cmp -s -- /etc/hostname <(printf '%s\n' "$guest") || refuse
}

prepare_candidate() {
    (( $# == 7 )) || usage
    local guest=$1 machine_id=$2 boot_id=$3 inputs candidate script_dir repo_root node_version verifier
    [[ $4 == --inputs && $6 == --output ]] || usage
    inputs=$5
    candidate=$7
    [[ $inputs == /* && $candidate == /* && $inputs != *$'\n'* && $candidate != *$'\n'* &&
       $inputs != *$'\r'* && $candidate != *$'\r'* && $candidate != */ ]] || usage
    fixed_guest "$guest" "$machine_id" "$boot_id"
    [[ $UID == 1000 && $EUID == 1000 ]] || refuse
    require_tool /usr/bin/uname
    require_tool /usr/bin/cmp
    [[ $(/usr/bin/uname -m) == x86_64 ]] || refuse
    [[ -f $inputs && ! -L $inputs && ! -e $candidate && ! -L $candidate ]] || refuse
    case $candidate in
        "$generation"|"$generation"/*|"$setup"|"$setup"/*) refuse ;;
    esac
    node_version=$(node -p 'process.versions.node') || refuse
    [[ $node_version == 26.12.1 ]] || refuse
    require_tool /usr/bin/dirname
    [[ -x /bin/pwd && ! -L /bin/pwd ]] || refuse
    script_dir=$(/usr/bin/dirname -- "${BASH_SOURCE[0]}") || refuse
    repo_root=$(CDPATH= cd -- "$script_dir/.." && /bin/pwd -P) || refuse
    verifier=$repo_root/scripts/verify-linux-first-install.mjs
    [[ -f $verifier && ! -L $verifier ]] || refuse

    # The existing verifier refuses an existing output and the second command
    # re-inspects exactly the candidate it just prepared. This branch never
    # installs, starts services, creates approvals, or modifies the G1 stage.
    node "$verifier" prepare --output "$candidate" --inputs "$inputs"
    node "$verifier" inspect-stage --candidate "$candidate"
}

require_tool() {
    local resolved
    resolved=$(/usr/bin/readlink -e -- "$1") || refuse
    case "$1:$resolved" in
        /usr/bin/awk:/usr/bin/gawk|/usr/bin/python3:/usr/bin/python3.12|/bin/bash:/usr/bin/bash) ;;
        *) [[ $1 == "$resolved" ]] || refuse ;;
    esac
    protected_directory "${resolved%/*}"
    protected_file "$resolved"
    [[ -x $resolved ]] || refuse
}

no_symlink_components() {
    local path=$1 part current=/
    local -a components
    [[ $path == /* ]] || refuse
    IFS=/ read -r -a components <<< "${path#/}"
    for part in "${components[@]}"; do
        [[ -n $part ]] || continue
        current="${current%/}/$part"
        [[ ! -L $current ]] || refuse
    done
}

protected_directory() {
    local path=$1 part current=/ record owner group mode
    local -a components
    [[ $path == /* ]] || refuse
    IFS=/ read -r -a components <<< "${path#/}"
    for part in "${components[@]}"; do
        [[ -n $part ]] || continue
        current="${current%/}/$part"
        [[ -d $current && ! -L $current ]] || refuse
        record=$(/usr/bin/stat -c '%u:%g:%a' -- "$current") || refuse
        IFS=: read -r owner group mode <<< "$record"
        [[ $owner == 0 && $group == 0 && $mode =~ ^[0-7]{3,4}$ ]] || refuse
        (( (8#$mode & 07022) == 0 )) || refuse
    done
}

protected_file() {
    local path=$1 required_mode=${2:-} expected_group=${3:-0} record owner group mode links
    no_symlink_components "$path"
    [[ -f $path && ! -L $path ]] || refuse
    record=$(/usr/bin/stat -c '%u:%g:%a:%h' -- "$path") || refuse
    IFS=: read -r owner group mode links <<< "$record"
    [[ $owner == 0 && $links == 1 && $mode =~ ^[0-7]{3,4}$ ]] || refuse
    [[ $expected_group == any || $group == "$expected_group" ]] || refuse
    [[ -z $required_mode || $mode == "$required_mode" ]] || refuse
    (( (8#$mode & 07022) == 0 )) || refuse
}

acl_is_exact() {
    local path=$1 expected=$2 actual
    actual=$(/usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/getfacl -cnp -- "$path") || refuse
    actual=$(printf '%s\n' "$actual" |
        /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/sort) || refuse
    expected=$(printf '%s\n' "$expected" |
        /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/sort) || refuse
    [[ $actual == "$expected" ]] || refuse
}

account() {
    local name=$1 expected_uid=$2 expected_gid=$3 record actual_name password uid gid gecos home shell groups
    record=$(/usr/bin/getent passwd "$name") || refuse
    IFS=: read -r actual_name password uid gid gecos home shell <<< "$record"
    [[ $actual_name == "$name" && $uid == "$expected_uid" && $gid == "$expected_gid" &&
       $home == /nonexistent && $shell == /usr/sbin/nologin ]] || refuse
    record=$(/usr/bin/getent group "$expected_gid") || refuse
    groups=$(/usr/bin/id -G "$name") || refuse
    [[ $groups == "$expected_gid" ]] || refuse
}

accounts_ready() {
    account gjc-bot 999 989
    account gjc-daemon 997 988
    account gjc-recovery 995 987
    local record name password uid gid gecos home shell groups
    record=$(/usr/bin/getent passwd 1000) || refuse
    IFS=: read -r name password uid gid gecos home shell <<< "$record"
    [[ $uid == 1000 && $gid == 1000 ]] || refuse
    groups=$(/usr/bin/id -G 1000) || refuse
    [[ $groups == 1000 ]] || refuse
    /usr/bin/getent group 1000 >/dev/null || refuse
}

property() {
    /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/systemctl show --property="$2" --value -- "$1"
}

unit_is_current() {
    local unit=$1 expected_invocation=$2 expected_pid=$3 expected_ticks=$4 \
        state substate main_pid invocation restarts restart cgroup stat_line proc_cgroup
    local -a fields
    state=$(property "$unit" ActiveState) || refuse
    substate=$(property "$unit" SubState) || refuse
    main_pid=$(property "$unit" MainPID) || refuse
    invocation=$(property "$unit" InvocationID) || refuse
    restarts=$(property "$unit" NRestarts) || refuse
    restart=$(property "$unit" Restart) || refuse
    cgroup=$(property "$unit" ControlGroup) || refuse
    [[ $state == active && $substate == running && $main_pid == "$expected_pid" &&
       $invocation == "$expected_invocation" && $restarts == 0 && $restart == no &&
       $cgroup == "/system.slice/$unit" ]] || refuse
    [[ $expected_pid =~ ^[1-9][0-9]{0,9}$ && $expected_ticks =~ ^[1-9][0-9]{0,19}$ &&
       $expected_invocation =~ ^[a-f0-9]{32}$ ]] || refuse
    (( expected_pid <= 2147483647 )) || refuse
    [[ -r /proc/$expected_pid/stat ]] || refuse
    [[ /proc/$expected_pid/ns/time -ef /proc/1/ns/time && /proc/self/ns/time -ef /proc/1/ns/time ]] || refuse
    stat_line=$(</proc/$expected_pid/stat) || refuse
    [[ $stat_line == "$expected_pid ("* ]] || refuse
    read -r -a fields <<< "${stat_line##*) }"
    [[ ${#fields[@]} -gt 19 && ${fields[0]} != [ZXx] && ${fields[19]} == "$expected_ticks" ]] || refuse
    proc_cgroup=$(</proc/$expected_pid/cgroup) || refuse
    [[ $proc_cgroup == "0::$cgroup" ]] || refuse
}

sha256_file() {
    local output
    output=$(/usr/bin/sha256sum -- "$1") || refuse
    output=${output%% *}
    [[ $output =~ $hash_re ]] || refuse
    printf '%s\n' "$output"
}

stage_copy_sha256() {
    local unsafe digest
    protected_directory "$generation"
    (
        CDPATH= cd -- "$generation" || exit 1
        unsafe=$(/usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/find . -mindepth 1 \
            \( ! -uid 0 -o ! -gid 0 -o \( ! -type d ! -links 1 \) -o \
            \( ! -type l \( -perm /7022 -o \( ! -type d ! -type f \) \) \) \) -printf x -quit) || exit 1
        [[ -z $unsafe ]] || exit 1
        /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/awk -v prefix="$generation/" '
            index($5, prefix) == 1 { nested = 1 }
            END { exit (NR == 0 || nested) }
        ' /proc/self/mountinfo || exit 1
        digest=$(/usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/find . -mindepth 1 -print0 |
            /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/sort -z |
            /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/tar --format=gnu --mtime=@0 \
                --owner=0 --group=0 --numeric-owner --no-recursion --null --files-from=- -cf - |
            /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/sha256sum) || exit 1
        printf '%s\n' "${digest%% *}"
    )
}

validate_readiness() {
    local guest=$1 machine_id=$2 boot_id=$3 review_sha=$4 stage_sha record boot_hex
    local registry_pid registry_invocation registry_ticks scope cursor observer_pid observer_invocation \
        observer_ticks copy_sha environment_sha environment_path
    local -a facts
    protected_file "$readiness" 400
    protected_file "$review" 400
    protected_file "$request" 400
    protected_file "$authority"
    protected_file "$generation/candidate.json"
    protected_file "$launcher" 444
    protected_file "$runtime_node"
    protected_directory /etc/gjc-remote
    [[ -x $runtime_node ]] || refuse
    acl_is_exact "$authority" $'user::rw-\nuser:995:r--\nuser:997:r--\nuser:1000:r--\ngroup::---\nmask::r--\nother::---'
    stage_sha=$(stage_copy_sha256) || refuse
    [[ $stage_sha =~ $hash_re ]] || refuse
    [[ $(sha256_file "$runtime_node") == "$runtime_node_sha256" ]] || refuse
    [[ $(sha256_file "$launcher") == "$launcher_sha256" ]] || refuse

    record=$(/usr/bin/python3 -I -S - "$guest" "$machine_id" "$boot_id" "$review_sha" "$stage_sha" \
        "$readiness" "$review" "$authority" "$request" "$generation/candidate.json" "$launcher" <<'PY'
import hashlib
import json
import os
import re
import stat
import sys

def fail():
    raise SystemExit(1)

def pairs(items):
    value = {}
    for key, item in items:
        if key in value:
            fail()
        value[key] = item
    return value

def reject_constant(_value):
    fail()

def read_bytes(path, limit):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_nlink != 1 or before.st_size > limit:
            fail()
        chunks = []
        remaining = limit + 1
        while remaining:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != \
           (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) or len(data) != after.st_size or len(data) > limit:
            fail()
        return data
    finally:
        os.close(fd)

def digest(path, limit):
    return hashlib.sha256(read_bytes(path, limit)).hexdigest()

def parse(raw):
    try:
        value = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=pairs, parse_constant=reject_constant)
        budget = [0]
        def bounded(item, depth):
            budget[0] += 1
            if depth > 32 or budget[0] > 100000:
                fail()
            if isinstance(item, dict):
                for key, child in item.items():
                    if not isinstance(key, str):
                        fail()
                    bounded(child, depth + 1)
            elif isinstance(item, list):
                for child in item:
                    bounded(child, depth + 1)
        bounded(value, 0)
        return value
    except (UnicodeError, json.JSONDecodeError, ValueError, RecursionError):
        fail()

def exact(value, keys):
    return isinstance(value, dict) and set(value) == set(keys)

def hex64(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) is not None

def pid(value):
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 2147483647

def invocation(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{32}", value) is not None

def ticks(value):
    return isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,19}", value) is not None

def boot(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}", value) is not None

def cursor(value):
    return isinstance(value, str) and re.fullmatch(r"s=[a-f0-9]{32};i=[a-f0-9]+;b=[a-f0-9]{32};m=[a-f0-9]+;t=[a-f0-9]+;x=[a-f0-9]+", value) is not None

guest, machine_id, boot_id, pinned_review_sha, stage_sha, ready_path, review_path, authority_path, request_path, candidate_path, launcher_path = sys.argv[1:]
if not re.fullmatch(r"[a-f0-9]{32}", machine_id) or not boot(boot_id) or not hex64(pinned_review_sha) or not hex64(stage_sha):
    fail()
ready = parse(read_bytes(ready_path, 65536))
review_bytes = read_bytes(review_path, 65536)
review = parse(review_bytes)
authority = parse(read_bytes(authority_path, 1 << 20))
if not exact(ready, ("schemaVersion", "kind", "bootId", "registry", "observer")) or \
   type(ready["schemaVersion"]) is not int or ready["schemaVersion"] != 1 or ready["kind"] != "gjc-successor-g1-readiness" or \
   ready["bootId"] != boot_id:
    fail()
registry_keys = ("unit", "invocationId", "pid", "startTicks", "scopeFingerprint", "initialJournalCursor")
observer_keys = ("unit", "invocationId", "pid", "startTicks")
if not exact(ready["registry"], registry_keys) or not exact(ready["observer"], observer_keys):
    fail()
registry = ready["registry"]
observer = ready["observer"]
if registry["unit"] != "gjc-first-install-registry.service" or observer["unit"] != "gjc-successor-observer.service" or \
   not invocation(registry["invocationId"]) or not invocation(observer["invocationId"]) or \
   not pid(registry["pid"]) or not pid(observer["pid"]) or not ticks(registry["startTicks"]) or \
   not ticks(observer["startTicks"]) or not hex64(registry["scopeFingerprint"]) or not cursor(registry["initialJournalCursor"]):
    fail()
review_keys = ("schemaVersion", "kind", "decision", "guest", "machineId", "bootId", "reviewer", "candidateSha256",
               "copySha256", "requestSha256", "launcherSha256", "scopeFingerprint", "environmentPath", "environmentSha256")
if not exact(review, review_keys) or type(review["schemaVersion"]) is not int or review["schemaVersion"] != 1 or \
   review["kind"] != "gjc-first-install-g1-independent-review" or review["decision"] != "approved" or \
   review["guest"] != guest or review["machineId"] != machine_id or review["bootId"] != boot_id:
    fail()
reviewer = review["reviewer"]
if not isinstance(reviewer, str) or not reviewer.strip() or len(reviewer) > 128 or \
   any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF or ord(c) == 127 for c in reviewer):
    fail()
for name in ("candidateSha256", "copySha256", "requestSha256", "launcherSha256", "scopeFingerprint", "environmentSha256"):
    if not hex64(review[name]):
        fail()
if not exact(authority, ("schemaVersion", "kind", "configurationFingerprint", "rolesFingerprint", "rootPaths",
                         "scopeFingerprint", "sdk", "serviceKey")) or authority["kind"] != "linux-service-state-scope" or \
   authority["schemaVersion"] != 1:
    fail()
if authority["scopeFingerprint"] != review["scopeFingerprint"] or registry["scopeFingerprint"] != review["scopeFingerprint"]:
    fail()
service_host = "gjc-first-install-daemon"
slug = re.sub(r"[^A-Za-z0-9]+", "-", service_host).lower().strip("-")[:32].rstrip("-") or "host"
service_key = slug + "-" + hashlib.sha256(service_host.encode("utf-8")).hexdigest()
environment_path = "/etc/gjc-remote/daemon-" + service_key + ".env"
if authority["serviceKey"] != service_key or review["environmentPath"] != environment_path:
    fail()
environment = read_bytes(environment_path, 4096)
if not environment.endswith(b"\n") or any(b != 10 and not 32 <= b <= 126 for b in environment):
    fail()
entries = environment[:-1].decode("ascii").split("\n")
if len(entries) != 5 or any("=" not in entry for entry in entries):
    fail()
values = pairs(entry.split("=", 1) for entry in entries)
if values.get("HOST_ID") != service_host or values.get("BOT_WS_URL") != "ws://127.0.0.1:13791" or \
   values.get("GJC_SHUTDOWN_TIMEOUT_MS") != "15000" or not hex64(values.get("HOST_TOKEN")) or \
   not re.fullmatch(r"[a-zA-Z0-9._-]{1,48}", values.get("HOST_LABEL", "")):
    fail()
if hashlib.sha256(review_bytes).hexdigest() != pinned_review_sha or \
   digest(candidate_path, 16 << 20) != review["candidateSha256"] or \
   digest(request_path, 1 << 20) != review["requestSha256"] or \
   digest(launcher_path, 1 << 20) != review["launcherSha256"] or \
   review["launcherSha256"] != "b2cb9af5c06f82cf676714a0ea4430d59571ba66eb893da43c22fe52412ab90c" or \
   review["copySha256"] != stage_sha or hashlib.sha256(environment).hexdigest() != review["environmentSha256"]:
    fail()
print("\n".join((str(registry["pid"]), registry["invocationId"], registry["startTicks"],
                   registry["scopeFingerprint"], registry["initialJournalCursor"], str(observer["pid"]),
                   observer["invocationId"], observer["startTicks"], review["copySha256"],
                   review["environmentSha256"], review["environmentPath"])))
PY
    ) || refuse
    mapfile -t facts <<< "$record"
    (( ${#facts[@]} == 11 )) || refuse
    registry_pid=${facts[0]}
    registry_invocation=${facts[1]}
    registry_ticks=${facts[2]}
    scope=${facts[3]}
    cursor=${facts[4]}
    observer_pid=${facts[5]}
    observer_invocation=${facts[6]}
    observer_ticks=${facts[7]}
    copy_sha=${facts[8]}
    environment_sha=${facts[9]}
    environment_path=${facts[10]}
    protected_file "$environment_path" 600
    acl_is_exact "$environment_path" $'user::rw-\ngroup::---\nother::---'
    unit_is_current "$registry_unit" "$registry_invocation" "$registry_pid" "$registry_ticks"
    unit_is_current "$observer_unit" "$observer_invocation" "$observer_pid" "$observer_ticks"

    boot_hex=${boot_id//-/}
    /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/journalctl --no-pager --output=json \
        --unit="$registry_unit" --boot="$boot_hex" --cursor="$cursor" -n 1 |
    /usr/bin/python3 -I -S -c '
import json, re, sys
def pairs(items):
    value = {}
    for key, item in items:
        if key in value: raise ValueError("duplicate key")
        value[key] = item
    return value
lines = sys.stdin.buffer.read(65537).splitlines()
if len(lines) != 1 or len(lines[0]) > 65536: raise SystemExit(1)
try: row = json.loads(lines[0].decode("utf-8", "strict"), object_pairs_hook=pairs)
except (UnicodeError, ValueError, json.JSONDecodeError): raise SystemExit(1)
cursor, boot_id, unit, invocation, pid, machine_id, scope = sys.argv[1:]
if not isinstance(row, dict) or row.get("__CURSOR") != cursor or row.get("_BOOT_ID") != boot_id or \
   row.get("_SYSTEMD_UNIT") != unit or row.get("_SYSTEMD_INVOCATION_ID") != invocation or \
   row.get("_PID") != pid or row.get("_MACHINE_ID") != machine_id or \
   row.get("MESSAGE") != "gjc-successor-registry-ready:" + scope: raise SystemExit(1)
' "$cursor" "$boot_hex" "$registry_unit" "$registry_invocation" "$registry_pid" "$machine_id" "$scope" || refuse

    printf '%s\n' "$registry_pid" "$registry_invocation" "$registry_ticks" "$scope" "$cursor" \
        "$observer_pid" "$observer_invocation" "$observer_ticks" "$copy_sha" "$environment_sha" "$environment_path"
}

preflight_g1() {
    (( $# == 4 )) || usage
    local guest=$1 machine_id=$2 boot_id=$3 review_sha=$4 record directory entries path
    local -a facts
    [[ $UID == 0 && $EUID == 0 && $- == *p* ]] || refuse
    fixed_guest "$guest" "$machine_id" "$boot_id"
    [[ $review_sha =~ $hash_re ]] || refuse
    require_tool /usr/bin/env
    require_tool /usr/bin/awk
    require_tool /usr/bin/getent
    require_tool /usr/bin/getfacl
    require_tool /usr/bin/id
    require_tool /usr/bin/journalctl
    require_tool /usr/bin/python3
    require_tool /usr/bin/sort
    require_tool /usr/bin/stat
    require_tool /usr/bin/systemctl
    require_tool /usr/bin/systemd-run
    require_tool /usr/bin/tar
    require_tool /usr/bin/find
    require_tool /usr/bin/sha256sum
    require_tool /usr/bin/cmp
    require_tool /usr/bin/hostname
    require_tool /bin/bash
    accounts_ready
    protected_directory "$generation"
    protected_directory "$setup"
    protected_directory /run/gjc-successor/observer
    # The installer hashes these two collectors for the startup evidence only after
    # it has committed. It drops the evidence, not the installation, if either file
    # has a write bit, and that evidence cannot be made again.
    protected_file "$controller/native-control/scripts/observe-linux-first-install-process.mjs" 444
    protected_directory /opt/gjc-successor/management/native-control/test-fixtures
    protected_file /opt/gjc-successor/management/native-control/test-fixtures/service-linux-successor-peer.mjs 444
    # The installer looks at work and home only after it has used up the one
    # attempt. The log directory is a documented requirement of the same kind.
    protected_directory /var/lib/gjc-first-install
    acl_is_exact /var/lib/gjc-first-install $'user::rwx\ngroup::r-x\nother::r-x'
    for directory in /var/lib/gjc-first-install/work /var/lib/gjc-first-install/home /var/log/gjc-first-install; do
        no_symlink_components "$directory"
        [[ -d $directory && $(/usr/bin/stat -c '%u:%g:%a' -- "$directory") == 997:988:700 ]] || refuse
        acl_is_exact "$directory" $'user::rwx\ngroup::---\nother::---'
        entries=$(/usr/bin/find "$directory" -mindepth 1 -printf x -quit) || refuse
        [[ -z $entries ]] || refuse
    done
    # It also opens a runtime configuration directory next to every parent.
    for path in /var/lib/gjc-first-install/.gjc /var/lib/.gjc /var/.gjc /.gjc; do
        [[ ! -e $path && ! -L $path ]] || refuse
    done
    [[ ! -e $attempt && ! -L $attempt ]] || refuse
    [[ ! -e $setup/g1-install.stdout && ! -L $setup/g1-install.stdout &&
       ! -e $setup/g1-install.stderr && ! -L $setup/g1-install.stderr ]] || refuse
    [[ $(/usr/bin/hostname) == "$guest" ]] || refuse
    record=$(validate_readiness "$guest" "$machine_id" "$boot_id" "$review_sha") || refuse
    mapfile -t facts <<< "$record"
    (( ${#facts[@]} == 11 )) || refuse
    printf '%s\n' "${facts[@]}"
}

confirm_startup_witness() {
    protected_directory "$attempt"
    protected_file "$attempt/startup-witness.json" 400
    /usr/bin/python3 -I -S - "$attempt" <<'PY'
import hashlib, json, os, stat, sys
parent = os.open(sys.argv[1], os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
name = 'startup-witness.json'
fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
def identity(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
def require(ok):
    if not ok:
        raise SystemExit('G1 startup evidence unavailable; preserve the installation and do not retry')
try:
    first = os.fstat(fd)
    require(first.st_mode == stat.S_IFREG | 0o400 and first.st_uid == first.st_gid == 0 and
            first.st_nlink == 1 and 0 < first.st_size <= 1048576)
    raw = os.read(fd, first.st_size + 1)
    require(len(raw) == first.st_size)
    data = json.loads(raw.decode('utf-8'))
    require(json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode() == raw)
    require(data['kind'] == 'gjc-first-install-startup-observation' and data['schemaVersion'] == 1)
    for receipt, journal in [('applicationWitness', 'journalEvidence'), ('preEnableWitness', 'preEnableJournalEvidence')]:
        encoded = json.dumps(data[journal], ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()
        require(hashlib.sha256(encoded).hexdigest() == data[receipt]['journalEvidenceFingerprint'])
    os.fsync(fd)
    os.fsync(parent)
    require(os.pread(fd, len(raw) + 1, 0) == raw and identity(first) == identity(os.fstat(fd)) ==
            identity(os.stat(name, dir_fd=parent, follow_symlinks=False)))
finally:
    os.close(fd)
    os.close(parent)
print(hashlib.sha256(raw).hexdigest())
PY
}

run_g1() {
    (( $# == 4 )) || usage
    local guest=$1 machine_id=$2 boot_id=$3 review_sha=$4 facts registry_pid registry_invocation \
        registry_ticks scope cursor observer_pid observer_invocation observer_ticks copy_sha environment_sha \
        environment_path unit load_state
    [[ $UID == 0 && $EUID == 0 && $- == *p* ]] || refuse
    facts=$(preflight_g1 "$guest" "$machine_id" "$boot_id" "$review_sha") || refuse
    # Recheck external guest pins and both long-lived unit identities at the
    # dispatch boundary; a preflight success alone is not a live readiness lease.
    fixed_guest "$guest" "$machine_id" "$boot_id"
    local -a launch_facts
    mapfile -t launch_facts <<< "$facts"
    (( ${#launch_facts[@]} == 11 )) || refuse
    registry_pid=${launch_facts[0]}
    registry_invocation=${launch_facts[1]}
    registry_ticks=${launch_facts[2]}
    scope=${launch_facts[3]}
    cursor=${launch_facts[4]}
    observer_pid=${launch_facts[5]}
    observer_invocation=${launch_facts[6]}
    observer_ticks=${launch_facts[7]}
    copy_sha=${launch_facts[8]}
    environment_sha=${launch_facts[9]}
    environment_path=${launch_facts[10]}
    [[ $registry_pid =~ ^[1-9][0-9]{0,9}$ && $scope =~ $hash_re && $environment_sha =~ $hash_re &&
       $copy_sha =~ $hash_re && $registry_pid != "$BASHPID" ]] || refuse
    # Candidate-bound names are not reused. A prior attempt, output, or systemd
    # unit is terminal even if the earlier execution failed before completion.
    unit=gjc-first-install-once-${copy_sha:0:8}.service
    load_state=$(property "$unit" LoadState) || refuse
    [[ $load_state == not-found ]] || refuse
    # Verify the protected inputs again immediately before dispatch.
    fixed_guest "$guest" "$machine_id" "$boot_id"
    unit_is_current "$registry_unit" "$registry_invocation" "$registry_pid" "$registry_ticks"
    unit_is_current "$observer_unit" "$observer_invocation" "$observer_pid" "$observer_ticks"
    set -C
    /usr/bin/systemd-run --quiet --wait --pipe --unit="$unit" --service-type=exec --expand-environment=no \
        --property=Restart=no --property=RuntimeMaxSec=infinity --property=TimeoutStartSec=infinity \
        --property=UMask=0077 --property=WorkingDirectory=/ \
        --property="BindsTo=$registry_unit $observer_unit" --property="After=$registry_unit $observer_unit" \
        -- /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C TZ=UTC \
        /bin/bash --noprofile --norc -p "$launcher" "$copy_sha" "$registry_pid" "$scope" "$environment_sha" \
        < "$request" > "$setup/g1-install.stdout" 2> "$setup/g1-install.stderr"
    # Never replace the product stdout or reinterpret an installation as
    # retryable if only the independent qualification artifact is missing.
    confirm_startup_witness
}

main() {
    (( $# >= 1 )) || usage
    case $1 in
        prepare)
            shift
            prepare_candidate "$@"
            ;;
        preflight)
            shift
            (( $# == 4 )) || usage
            local guest=$1 machine_id=$2 boot_id=$3 review_sha=$4
            preflight_g1 "$guest" "$machine_id" "$boot_id" "$review_sha" >/dev/null
            printf 'G1 preflight passed for %s at boot %s.\n' "$guest" "$boot_id"
            ;;
        run)
            shift
            run_g1 "$@"
            ;;
        *) usage ;;
    esac
}

main "$@"
