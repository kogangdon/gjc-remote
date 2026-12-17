#!/bin/bash -p
# Only on gjc-issue240-first-install. Before starting privileged Bash with
# a clean environment the trusted administrator must independently review the
# copy and verify this installed launcher itself. Never run from checkout.
if [[ ${BASH_SOURCE[0]} != "$0" || ${#BASH_SOURCE[@]} != 1 ]] || (return 0 2>/dev/null); then
    return 64 || exit 64
fi
set -euo pipefail
umask 077
export LC_ALL=C
readonly generation=/opt/gjc-first-install/g003-first-install-v1
readonly setup=/etc/gjc-first-install/g003-first-install-v1
readonly attempt=$setup/install-attempt
readonly controller=$generation/controller
readonly launcher=$controller/native-control/scripts/install-linux.sh
readonly bin=$controller/node_modules/.bin/gjc-remote-service
readonly entry=$controller/native-control/src/service-entrypoint.js
readonly network=$controller/native-control/src/service-linux-first-install-network.js
readonly runtime=$controller/runtime/bin
readonly peer_uid=999 peer_gid=989
readonly owner_gid=0
readonly hash='^[0-9a-f]{64}$'
if (( $# != 4 )) || [[ ! $1 =~ $hash || ! $2 =~ ^[1-9][0-9]{0,9}$ || ! $3 =~ $hash || ! $4 =~ $hash ]] || (( $2 > 2147483647 )); then
    printf '%s\n' 'Usage: install-linux.sh COPY_SHA256 PEER_PID SCOPE_FINGERPRINT ENV_SHA256 < request.json' >&2
    exit 64
fi
readonly copy=$1 peer=$2 scope=$3 environment=$4
refuse() {
    printf '%s\n' 'Refusing install: protected Linux installation launch required.' >&2
    exit 1
}
if [[ $- != *p* || $UID != 0 || $EUID != 0 || $0 != "$launcher" || $peer == "$$" ]]; then
    refuse
fi
os() {
    /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C "$@"
}
as_peer() {
    os /usr/bin/setpriv --reuid="$peer_uid" --regid="$peer_gid" --clear-groups \
        --no-new-privs --bounding-set=-all --inh-caps=-all --ambient-caps=-all -- "$@"
}
protected_directory() {
    local dir=$1 parent=${1%/*} mode
    if [[ $dir != / ]]; then
        protected_directory "${parent:-/}"
    fi
    [[ ! -L $dir && -d $dir && -O $dir && -G $dir ]] || refuse
    mode=$(os /usr/bin/stat -c %a -- "$dir")
    (( (8#$mode & 07022) == 0 )) || refuse
}
start_time() {
    local line fields
    if [[ $1 == "$$" ]]; then
        line=$(<"/proc/$1/stat") || exit 1
    else
        line=$(as_peer /usr/bin/cat "/proc/$1/stat") || exit 1
    fi
    # comm may itself contain spaces, newlines and parentheses.
    read -r -a fields <<< "${line##*) }"
    [[ $line == "$1 ("* && ${fields[0]} != [ZXx] && ${fields[19]} =~ ^[1-9][0-9]*$ ]] || exit 1
    printf '%s' "${fields[19]}"
}
private_topology() {
    as_peer /usr/bin/awk '
        NR == 3 && $1 == "lo:" { loopback = 1 }
        END { exit !(NR == 3 && loopback) }
    ' "/proc/$peer/net/dev" || refuse
    as_peer /usr/bin/awk '
        NR == 1 && $1 == "Iface" { header = 1 }
        NR > 1 && $1 != "lo" { external = 1 }
        END { exit (!header || external) }
    ' "/proc/$peer/net/route" || refuse
    as_peer /usr/bin/awk 'NF != 10 || $NF != "lo" { exit 1 }' "/proc/$peer/net/ipv6_route" || refuse
}
verify_and_claim() {
    local unsafe digest candidate boot installer_start peer_start net device inode dir mode profile guest
    os /usr/bin/awk -v uid="$UID" -v gid="$owner_gid" '
        $1 == "Uid:" { u = NF == 5 && $2 == uid && $3 == uid && $4 == uid && $5 == uid }
        $1 == "Gid:" { g = NF == 5 && $2 == gid && $3 == gid && $4 == gid && $5 == gid }
        $1 == "Groups:" { groups = 1; for (i = 2; i <= NF; i++) if ($i != gid) groups = 0 }
        END { exit !(u && g && groups) }
    ' "/proc/$$/status" || refuse
    protected_directory "$generation"
    for dir in "$generation" "${generation%/*}" "${generation%/*/*}"; do
        mode=$(os /usr/bin/stat -c %a -- "$dir")
        (( (8#$mode & 0111) == 0111 )) || refuse
    done
    protected_directory "$setup"
    # mountinfo also identifies same-device bind mounts that -xdev misses.
    os /usr/bin/awk -v prefix="$generation/" '
        index($5, prefix) == 1 { nested = 1 }
        END { exit (NR == 0 || nested) }
    ' /proc/self/mountinfo || refuse
    cd "$generation"
    # Physical walk: never follow aliases. Their link text is part of the
    # reviewed digest. Neither aliases nor regular files may have hard links.
    unsafe=$(os /usr/bin/find . -mindepth 1 \( ! -uid "$UID" -o ! -gid "$owner_gid" -o \
        \( ! -type d ! -links 1 \) -o \( ! -type l \( -perm /7022 -o \( ! -type d ! -type f \) \) \) \
        \) -printf x -quit)
    [[ -z $unsafe ]] || refuse
    digest=$(os /usr/bin/find . -mindepth 1 -print0 | os /usr/bin/sort -z |
        os /usr/bin/tar --format=gnu --mtime=@0 --owner=0 --group=0 --numeric-owner --no-recursion --null --files-from=- -cf - |
        os /usr/bin/sha256sum)
    [[ ${digest%% *} == "$copy" ]] || refuse
    protected_directory "$controller/native-control/scripts"
    protected_directory "$controller/native-control/src"
    protected_directory "$controller/node_modules/.bin"
    protected_directory "$runtime"
    [[ ! -L $network && -f $network ]] || refuse
    # Here strings supply exactly one LF; cmp also rejects NULs and trailing data.
    if os /usr/bin/cmp -s -- "$network" - <<< "export const FIRST_INSTALL_NETWORK = 'systemd-private';"; then
        profile=systemd-private
    elif os /usr/bin/cmp -s -- "$network" - <<< "export const FIRST_INSTALL_NETWORK = 'guest-loopback';"; then
        profile=guest-loopback
    else
        refuse
    fi
    if [[ -L $launcher || ! -f $launcher || -L candidate.json || ! -f candidate.json ||
          -L $runtime/node || ! -f $runtime/node || ! -x $runtime/node ||
          -L $runtime/gjc-remote-service || -e $runtime/gjc-remote-service ||
          -L $controller/node_modules/.bin/node || -e $controller/node_modules/.bin/node ||
          -L $entry || ! -f $entry || ! -x $entry || ! -L $bin || ! $bin -ef $entry ]]; then
        refuse
    fi
    candidate=$(os /usr/bin/sha256sum candidate.json)
    candidate=${candidate%% *}
    cd /
    boot=$(</proc/sys/kernel/random/boot_id)
    [[ $candidate =~ $hash && $boot =~ ^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$ ]] || refuse
    installer_start=$(start_time "$$")
    peer_start=$(start_time "$peer")
    as_peer /usr/bin/awk -v uid="$peer_uid" -v gid="$peer_gid" '
        $1 == "Uid:" { u = NF == 5 && $2 == uid && $3 == uid && $4 == uid && $5 == uid }
        $1 == "Gid:" { g = NF == 5 && $2 == gid && $3 == gid && $4 == gid && $5 == gid }
        END { exit !(u && g) }
    ' "/proc/$peer/status" || refuse
    as_peer /usr/bin/awk '
        END { exit !(NR == 1 && $0 == "0::/system.slice/gjc-first-install-registry.service") }
    ' "/proc/$peer/cgroup" || refuse
    guest=$(os /usr/bin/stat -Lc '%d %i' -- /proc/1/ns/net)
    [[ $guest =~ ^[0-9]+\ [1-9][0-9]*$ && $guest == "$(os /usr/bin/stat -Lc '%d %i' -- /proc/self/ns/net)" ]] || refuse
    net=$(as_peer /usr/bin/stat -Lc '%d %i' -- "/proc/$peer/ns/net")
    [[ $net =~ ^[0-9]+\ [1-9][0-9]*$ ]] || refuse
    if [[ $profile == systemd-private ]]; then
        [[ $net != "$guest" ]] || refuse
        private_topology
    else
        [[ $net == "$guest" ]] || refuse
    fi
    [[ $peer_start == "$(start_time "$peer")" ]] || refuse
    read -r device inode <<< "$net"

    # One atomic claim. Even an incomplete attempt or failed exec is terminal.
    os /usr/bin/mkdir -m 0700 -- "$attempt"
    os /usr/bin/sync "$setup"
    set -C
    printf '{"schemaVersion":1,"profile":"direct-reviewed-copy-v1","networkProfile":"%s","copySha256":"%s","candidateSha256":"%s","scopeFingerprint":"%s","environmentSha256":"%s","installer":{"pid":%s,"startTime":"%s","bootId":"linux:%s"},"peerProcess":{"pid":%s,"startTime":"%s","bootId":"linux:%s","netns":{"device":"%s","inode":"%s"}}}\n' \
        "$profile" "$copy" "$candidate" "$scope" "$environment" "$$" "$installer_start" "$boot" "$peer" "$peer_start" "$boot" "$device" "$inode" > "$attempt/launch.json"
    os /usr/bin/chmod 0400 -- "$attempt/launch.json"
    os /usr/bin/sync "$attempt/launch.json" "$attempt"
}
verify_and_claim </dev/null
# Preserve installer PID, original stdin and exit status.
exec /usr/bin/env -i PATH="$runtime:$controller/node_modules/.bin" \
    HOME=/nonexistent LANG=C LC_ALL=C TZ=UTC gjc-remote-service install
